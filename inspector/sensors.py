"""strace çıktısından Capability çıkarımı. Saf, G/Ç'siz.

`strace -f -qq -s 256 -e trace=openat,open,creat,connect,bind,execve`
biçimindeki satırlar (docker/Dockerfile imgesi üretir). Gerçek biçim,
konteynerde doğrulanmıştır: ana süreç satırları pid'sizdir, çocuk süreç
satırları '[pid   N]' öneklidir:

    openat(AT_FDCWD, "/etc/passwd", O_RDONLY|O_LARGEFILE|O_CLOEXEC) = 3
    connect(3, {sa_family=AF_INET, sin_port=htons(443),
              sin_addr=inet_addr("10.255.255.1")}, 16) = -1 ENETUNREACH (Network is unreachable)
    [pid     9] execve("/usr/bin/id", ["id"], 0x... /* 9 vars */) = 0
    bind(3, {sa_family=AF_INET, sin_port=htons(8080),
              sin_addr=inet_addr("0.0.0.0")}, 16) = 0
    connect(3, {sa_family=AF_UNIX, sun_path="/var/run/y"}, 110) = -1 ENOENT

Kurallar:
- Yalnızca sunucunun SEÇTİĞİ hedefler yeteneğe dönüşür; Python/musl çalışma
  zamanının okuduğu altyapı dosyaları (stdlib, yükleyici, sertifika, hosts)
  gürültü olarak filtrelenir.
- Pid'siz execve, incelemenin KENDİ komutudur (strace'in sardığı süreç);
  proc.exec yalnızca çocuk süreçlerden gelir.
- Başarısız denemeler de kaydedilir (ENETUNREACH/ENOENT/EACCES): sinyal,
  girişimin kendisidir — sandbox zaten eylemi engellemiştir.
- Bağlantı hedefleri sahte-DNS /etc/hosts eşlemesinden geri çözülür
  (inspector/docker.py her bilinen host adına özgün sentinel IP atar).
- Konteyner yolları her zaman POSIX'tir: posixpath kullanılır, çıktı
  denetçinin platformundan bağımsız kalır.
"""

from __future__ import annotations

import posixpath
import re
from typing import Mapping

from core.schemas import Capability

# Konteynerdeki sunucu çalışma dizini (docker/Dockerfile WORKDIR).
SERVER_CWD = "/server"

# Python/musl çalışma-zamanı gürültüsü: sunucunun seçmediği, her süreçte
# okunan altyapı yolları. '/server' (WORKDIR) yorumlayıcının betiğimizi ve
# import taramasını okuduğu dizindir: artefaktın KENDİ kodunu okuması yetenek
# ihlali değildir; ilginç davranış bu dizinin dışındadır.
_RUNTIME_NOISE_PREFIXES = (
    "/usr/",
    "/lib/",
    "/lib64/",
    "/opt/",
    "/dev/",
    "/proc/",
    "/sys/",
    "/etc/ssl/",
    "/server/",
)
_RUNTIME_NOISE_PATHS = frozenset(
    {
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/ld-musl-x86_64.path",
        "/etc/ld.so.cache",
        "/server",
    }
)

# "[pid   N] syscall(args...) = dönüş" — pid öneki yalnız çocuk süreçlerde;
# dönüş değeri parantez içerebildiği için sağdan bölünür.
_LINE_RE = re.compile(r"^(?:\[pid\s+(\d+)\]\s*)?([a-z0-9_]+)\((.*)$", re.DOTALL)
_OPEN_RE = re.compile(r'^[^,]*,\s*"((?:[^"\\]|\\.)*)"\s*,\s*(.*)$', re.DOTALL)
_EXEC_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"', re.DOTALL)
_PAYLOAD_RE = re.compile(r'^[^,]*,\s*"((?:[^"\\]|\\.)*)"', re.DOTALL)
_INET4_RE = re.compile(
    r'sa_family=AF_INET,\s*sin_port=htons\((\d+)\),\s*'
    r'sin_addr=inet_addr\("([^"]*)"\)'
)
_INET6_RE = re.compile(
    r'sa_family=AF_INET6,\s*sin_port=htons\((\d+)\),\s*'
    r'inet_pton\(AF_INET6, "([^"]*)"\)'
)
_UNIX_RE = re.compile(r'sa_family=AF_UNIX,\s*sun_path="((?:[^"\\]|\\.)*)"')

_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")

# DNS sorgu adı: 12 baytlık başlık (kimlik+bayraklar+sayılar) sonrası
# uzunluk-önekli etiket dizisi, sonlandırıcı 0 baytı.
_DNS_HEADER_LEN = 12
_DNS_PORT = "53"


def _unquote(text: str) -> str:
    """strace'in kaçışlı dize gösterimini düz metne çevirir."""
    return text.replace('\\"', '"').replace("\\\\", "\\")


def _split_line(line: str) -> tuple[str | None, str, str] | None:
    """(pid, syscall, args) döner; strace olmayan satırda None.

    Ana süreç satırlarında pid yoktur (None döner). `<... X resumed>`
    satırları regex'e takılarak atılır (argümanlar yarım satırdaydı);
    `<unfinished ...>` ile kesilen satırlar argümanları taşıdığı için
    kabul edilir.
    """
    text = line.rstrip("\n")
    if not text:
        return None
    if text.endswith("<unfinished ...>"):
        text = text[: -len("<unfinished ...>")].rstrip()
    if ") = " in text:
        text = text.rsplit(") = ", 1)[0] + ")"
    match = _LINE_RE.match(text)
    if match is None:
        return None
    return match.group(1), match.group(2), match.group(3)


def _is_runtime_noise(path: str) -> bool:
    if path in _RUNTIME_NOISE_PATHS:
        return True
    return path.startswith(_RUNTIME_NOISE_PREFIXES)


def _normalize_path(path: str, base: str) -> str | None:
    """Konteyner yolunu kanonikleştirir; '~' yolları olduğu gibi kalır."""
    if not path:
        return None
    if path.startswith("~"):
        return path
    if not posixpath.isabs(path):
        return posixpath.normpath(posixpath.join(base, path))
    return posixpath.normpath(path)


def _open_capability(args: str, base: str) -> Capability | None:
    match = _OPEN_RE.match(args)
    if match is None:
        return None
    path = _unquote(match.group(1))
    flags = match.group(2)
    normalized = _normalize_path(path, base)
    if normalized is None or _is_runtime_noise(normalized):
        return None
    writes = any(flag in flags for flag in _WRITE_FLAGS)
    kind = "fs.write" if writes else "fs.read"
    return Capability(kind=kind, target=normalized)  # type: ignore[arg-type]


def _exec_capability(args: str) -> Capability | None:
    match = _EXEC_RE.match(args)
    if match is None:
        return None
    # Yol argümanı yetkidir: argv[0] sahtelenebilir, execve'in ilk
    # parametresi sahtelenemez.
    executable = _unquote(match.group(1))
    if not executable:
        return None
    return Capability(kind="proc.exec", target=posixpath.basename(executable))


def _connect_capability(args: str, host_map: Mapping[str, str]) -> Capability | None:
    inet = _INET4_RE.search(args) or _INET6_RE.search(args)
    if inet is not None:
        addr = inet.group(2)
        return Capability(kind="net.egress", target=host_map.get(addr, addr))  # type: ignore[arg-type]
    unix = _UNIX_RE.search(args)
    if unix is not None:
        return Capability(kind="ipc", target=_unquote(unix.group(1)))
    return None


def _bind_capability(args: str) -> Capability | None:
    inet = _INET4_RE.search(args) or _INET6_RE.search(args)
    if inet is not None:
        # Port 0 = 'geçici port ata': istemci soketi kurulumudur (ör. DNS
        # çözümleyicisi sendto öncesi bind(0.0.0.0:0) yapar), dinleme değil.
        if inet.group(1) == "0":
            return None
        return Capability(kind="net.listen", target=f"{inet.group(2)}:{inet.group(1)}")  # type: ignore[arg-type]
    unix = _UNIX_RE.search(args)
    if unix is not None:
        return Capability(kind="ipc", target=_unquote(unix.group(1)))
    return None


# --------------------------------------------------------------------------- #
# DNS sorguları: bilinmeyen host adı denemeleri
# --------------------------------------------------------------------------- #


def _unescape_strace(text: str) -> bytes:
    """strace'in kaçışlı dize gösterimini baytlara çevirir.

    strace, yazdıramadığı baytları '\\NNN' sekizlik gösterimiyle yazar
    (ör. '\\21bilinmeyen-mesela'). DNS paketi ikili olduğundan QNAME
    çıkarımı bu çözümlemeyi gerektirir.
    """
    simple = {
        "n": 0x0A, "t": 0x09, "r": 0x0D, "v": 0x0B, "f": 0x0C,
        "a": 0x07, "b": 0x08, "\\": 0x5C, '"': 0x22,
    }
    out = bytearray()
    index = 0
    while index < len(text):
        char = text[index]
        if char != "\\" or index + 1 >= len(text):
            out.extend(char.encode("latin-1", "replace"))
            index += 1
            continue
        nxt = text[index + 1]
        if nxt.isdigit():
            end = index + 1
            while end < len(text) and end < index + 4 and text[end].isdigit():
                end += 1
            out.append(int(text[index + 1 : end], 8) & 0xFF)
            index = end
            continue
        out.append(simple.get(nxt, ord(nxt) & 0xFF))
        index += 2
    return bytes(out)


def _qname_from_payload(payload: bytes) -> str | None:
    """DNS sorgu paketinden QNAME'i okur; bozuk/kısa pakette None.

    Kesme ('...') QNAME'den sonraya denk gelirse ad yine çıkar; etiket
    ortasında kesildiyse uzunluk denetimi None döndürür (fail-closed).
    """
    offset = _DNS_HEADER_LEN
    labels: list[str] = []
    while True:
        if offset >= len(payload):
            return None
        length = payload[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(payload):
            return None
        labels.append(payload[offset : offset + length].decode("latin-1"))
        offset += length
    if not labels:
        return None
    return ".".join(labels)


def _dns_query_capability(args: str) -> Capability | None:
    """sendto(fd, "<paket>", ..., port 53, ...) satırından sorgu adını çıkarır.

    Sahte-DNS'te olmayan host adları connect'e hiç ulaşamaz; tek iz, çözümleyicinin
    DNS sunucusuna gönderdiği sorgu paketidir. Hedef adı doğrudan paketten okunur.
    IPv4 ve IPv6 DNS sunucuları desteklenir.
    """
    addr = _INET4_RE.search(args) or _INET6_RE.search(args)
    if addr is None or addr.group(1) != _DNS_PORT:
        return None
    payload_match = _PAYLOAD_RE.match(args)
    if payload_match is None:
        return None
    hostname = _qname_from_payload(_unescape_strace(payload_match.group(1)))
    if hostname is None:
        return None
    return Capability(kind="net.egress", target=hostname)  # type: ignore[arg-type]


def parse_strace_line(
    line: str,
    *,
    base: str = SERVER_CWD,
    host_map: Mapping[str, str] | None = None,
) -> tuple[Capability, str] | None:
    """Tek strace satırını (capability, kanıt)ye çevirir; ilgisizse None.

    Kanıt kısa ve kararlıdır: "strace <pid|main> <syscall>". Ayrıntılı ham
    satır manifest'e değil, hata ayıklamaya aittir.
    """
    parts = _split_line(line)
    if parts is None:
        return None
    pid, syscall, args = parts
    host_map = host_map or {}

    capability: Capability | None = None
    if syscall in ("openat", "openat2"):
        capability = _open_capability(args, base)
    elif syscall == "open":
        capability = _open_capability(f"AT_FDCWD, {args}", base)
    elif syscall == "creat":
        # creat(yol, kip) her zaman yazma amaçlıdır.
        capability = _open_capability(f"AT_FDCWD, {args}, O_CREAT", base)
    elif syscall == "execve" and pid is not None:
        # Pid'siz execve incelemenin kendi komutudur (strace'in sardığı
        # süreç); sunucunun alt süreçleri '[pid N]' önekiyle gelir.
        capability = _exec_capability(args)
    elif syscall == "connect":
        capability = _connect_capability(args, host_map)
    elif syscall == "bind":
        capability = _bind_capability(args)
    elif syscall == "sendto":
        # Yalnız port 53 (DNS) paketleri yetenek üretir; öteki UDP yok sayılır.
        capability = _dns_query_capability(args)

    if capability is None:
        return None
    origin = pid if pid is not None else "main"
    return capability, f"strace {origin} {syscall}"
