"""strace çıktısından Capability çıkarımı. Saf, G/Ç'siz.

`strace -f -qq -yy -s 4096 -e trace=openat,open,creat,connect,bind,execve,sendto,write,writev`
biçimindeki satırlar (docker/Dockerfile imgesi üretir). Gerçek biçim,
konteynerde doğrulanmıştır: ana süreç satırları pid'sizdir, çocuk süreç
satırları '[pid   N]' öneklidir; -yy fd argümanlarını hedefiyle süsler:

    openat(AT_FDCWD</server>, "/etc/passwd", O_RDONLY|O_LARGEFILE|O_CLOEXEC) = 3</etc/passwd>
    connect(3<TCP:[6366]>, {sa_family=AF_INET, sin_port=htons(443),
              sin_addr=inet_addr("10.255.255.1")}, 16) = -1 ENETUNREACH (Network is unreachable)
    [pid     9] execve("/usr/bin/id", ["id"], 0x... /* 9 vars */) = 0
    bind(3, {sa_family=AF_INET, sin_port=htons(8080),
              sin_addr=inet_addr("0.0.0.0")}, 16) = 0
    connect(3, {sa_family=AF_UNIX, sun_path="/var/run/y"}, 110) = -1 ENOENT
    write(3</tmp/agentgate-cache.bin>, "probe", 5) = 5
    write(3</tmp/silinen.bin>(deleted), "gizli", 5) = 5
    write(1<pipe:[1418]>, "{\"jsonrpc\": ...}", 44) = 44
    [pid     9] writev(1<pipe:[7632]>, [{iov_base="uid=65534(nobody)", iov_len=56},
              {iov_base="\n", iov_len=1}], 2) = 57

(Örnek satırlar okunabilirlik için bölünmüştür; strace çıktısı tek satırdır.)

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
- Yazma kanıtı (Faz 2b): dosya fd'sine write/writev, fs.write yeteneğine
  içerik kanıtı (bytes/sha256/sample) ekler; execve yapmış çocuk pid'nin
  boru/soket yazmaları exec-çıktı kanıtına dönüşür (collect_strace). Ana
  sürecin kendi protokol yazmaları (fd 1/2 boru) kanıt üretmez. sha256 ve
  sample yalnızca strace'in gösterdiği kesit üzerindir; bytes dönüş
  değerinden gerçek yazılan miktardır (başarısız yazmada 0).
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping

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

# /proc/ genel olarak gürültüdür AMA /proc/self/environ duyarlı hedeftir:
# ortam değişkenlerini (sırlar dahil) buradan okumak klasik sızıntı yoludur.
# Çalışma zamanı bunu kendi kendine okumaz (konteynerde ölçüldü); yalnızca
# sunucunun kendi denemesi buraya düşer.
_PROC_SENSITIVE_PATHS = frozenset({"/proc/self/environ"})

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

# --------------------------------------------------------------------------- #
# Yazma kanıtı (Faz 2b): write/writev satırları
# --------------------------------------------------------------------------- #

# Kanıt dizisinde taşınan içerik kesiti üst sınırı (bayt) ve exec argv
# örneği üst sınırı (karakter).
_WRITE_SAMPLE_MAX = 64
_ARGV_SAMPLE_MAX = 96
# strace -s kesmesi dizinin sonuna '...' ekler; (deleted) işareti fd
# süslemesinin > kapanışından SONRA gelir: 3</tmp/x>(deleted).
_TRUNCATION_SUFFIX = "..."
_DELETED_MARKER = "(deleted)"
# '/memfd:' bir dosya sistemi yolu değildir; fs.write hedefi olamaz.
_NON_FILE_PREFIXES = ("/memfd:",)

_WRITE_FD_RE = re.compile(r"^(\d+)<([^>]*)>")
_WRITE_BUF_RE = re.compile(r'^\s*,\s*"((?:[^"\\]|\\.)*)"\s*,\s*(\d+)')
_IOVEC_RE = re.compile(r'\{iov_base="((?:[^"\\]|\\.)*)",\s*iov_len=(\d+)\}')
_RETVAL_INT_RE = re.compile(r"^\s*(-?\d+)")
_EXEC_ARGV_RE = re.compile(r'^"((?:[^"\\]|\\.)*)",\s*\[((?:[^\[\]]|\\.)*)\]')

# DNS sorgu adı: 12 baytlık başlık (kimlik+bayraklar+sayılar) sonrası
# uzunluk-önekli etiket dizisi, sonlandırıcı 0 baytı.
_DNS_HEADER_LEN = 12
_DNS_PORT = "53"


def _unquote(text: str) -> str:
    """strace'in kaçışlı dize gösterimini düz metne çevirir."""
    return text.replace('\\"', '"').replace("\\\\", "\\")


def _split_line(line: str) -> tuple[str | None, str, str, str] | None:
    """(pid, syscall, args, dönüş_değeri) döner; strace olmayan satırda None.

    Ana süreç satırlarında pid yoktur (None döner). `<... X resumed>`
    satırları regex'e takılarak atılır (argümanlar yarım satırdaydı);
    `<unfinished ...>` ile kesilen satırlar argümanları taşıdığı için
    kabul edilir. Dönüş değeri write kanıtında gerçek bayt sayısıdır.
    """
    text = line.rstrip("\n")
    if not text:
        return None
    if text.endswith("<unfinished ...>"):
        text = text[: -len("<unfinished ...>")].rstrip()
    retval = ""
    if ") = " in text:
        text, _, retval = text.rpartition(") = ")
        text += ")"
    match = _LINE_RE.match(text)
    if match is None:
        return None
    return match.group(1), match.group(2), match.group(3), retval


def _is_runtime_noise(path: str) -> bool:
    if path in _PROC_SENSITIVE_PATHS:
        return False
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


def _exec_argv(args: str) -> str:
    """execve argv listesini ham strace gösterimiyle sınırlı uzunlukta döner.

    Ör. '"/bin/sh", ["sh", "-c", "curl x"], ...' -> '["sh", "-c", "curl x"]'.
    Kaçışlar strace gösteriminde korunur; çözümleme yapılmaz (örnektir).
    """
    match = _EXEC_ARGV_RE.match(args)
    if match is None:
        return ""
    raw = "[" + match.group(2) + "]"
    if len(raw) > _ARGV_SAMPLE_MAX:
        return raw[:_ARGV_SAMPLE_MAX] + _TRUNCATION_SUFFIX
    return raw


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
# write / writev: yazma içerik ve exec-çıktı kanıtı (Faz 2b)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class WriteCapture:
    """write/writev satırından çıkarılan yazma kanıtı (saf veri).

    `visible` yalnızca strace'in gösterdiği kesittir (kesme işareti
    ayıklanmış); `actual` dönüş değerinden gerçek yazılan bayttır,
    `requested` istenen toplam bayttır.
    """

    decoration: str  # fd hedef süslemesi: '/tmp/x', 'pipe:[N]', 'TCP:[..]'
    is_file: bool  # süsleme fs.write hedefi olarak yorumlanabilir mi
    visible: bytes
    actual: int
    truncated: bool


def _decode_segment(raw: str, declared_len: int) -> tuple[bytes, bool]:
    """Bir tampon kesidini çözer; (kesit, kesildi_mi) döner.

    strace, -s sınırında kesilen dizilerin sonuna '...' ekler. Görünen
    bayt sayısı bildirilen uzunluktan küçükse kesme vardır ve işaret ham
    metinden ayıklanır. İçeriği gerçekten '...' ile biten kesilmemiş bir
    yazma (görünen == uzunluk) işaretsiz kalır.
    """
    truncated = len(_unescape_strace(raw)) < declared_len
    if truncated and raw.endswith(_TRUNCATION_SUFFIX):
        raw = raw[: -len(_TRUNCATION_SUFFIX)]
    return _unescape_strace(raw), truncated


def _write_head(args: str, retval: str) -> tuple[str, str, int] | None:
    """(fd_süslemesi, kalan_argümanlar, gerçek_yazılan) döner.

    Süsleme yoksa (-yy kapalı ya da tanınmayan biçim) veya dönüş değeri
    sayıya çözümlenemiyorsa None: fail-closed, kanıt üretilmez.
    """
    fd_match = _WRITE_FD_RE.match(args)
    if fd_match is None:
        return None
    retval_match = _RETVAL_INT_RE.match(retval)
    if retval_match is None:
        return None
    rest = args[fd_match.end():]
    if rest.startswith(_DELETED_MARKER):
        rest = rest[len(_DELETED_MARKER):]
    return fd_match.group(2), rest, max(0, int(retval_match.group(1)))


def _is_file_decoration(decoration: str) -> bool:
    """fd süslemesi fs.write hedefi mi?

    Boru/soket hedefleri ('pipe:[..]', 'TCP:[..]', 'UDP:[..]') '/' ile
    başlamaz; '/dev/...' gürültü filtresine takılır; '/memfd:' yol değildir.
    """
    if not decoration.startswith("/"):
        return False
    return not decoration.startswith(_NON_FILE_PREFIXES)


def _capture_write(args: str, retval: str) -> WriteCapture | None:
    """write/writev satırını kanıta çevirir; tanınmayan biçimde None."""
    head = _write_head(args, retval)
    if head is None:
        return None
    decoration, rest, actual = head
    # writev yönlendirmesi REST'İN BAŞINA bağlanır: içerikte geçen
    # '[{iov_base=' dizisi düz write'ı writev yoluna sokamaz.
    if rest.startswith(", [{iov_base="):
        return _capture_writev(decoration, rest, actual)
    buf_match = _WRITE_BUF_RE.match(rest)
    if buf_match is None:
        return None
    requested = int(buf_match.group(2))
    visible, truncated = _decode_segment(buf_match.group(1), requested)
    return WriteCapture(
        decoration=decoration,
        is_file=_is_file_decoration(decoration),
        visible=visible,
        actual=actual,
        truncated=truncated,
    )


def _capture_writev(decoration: str, rest: str, actual: int) -> WriteCapture | None:
    """writev iovec dizisini tek kesitte birleştirir."""
    segments = _IOVEC_RE.findall(rest)
    if not segments:
        return None
    visible = bytearray()
    truncated = False
    for raw, length_text in segments:
        chunk, chunk_truncated = _decode_segment(raw, int(length_text))
        truncated = truncated or chunk_truncated
        visible.extend(chunk)
    return WriteCapture(
        decoration=decoration,
        is_file=_is_file_decoration(decoration),
        visible=bytes(visible),
        actual=actual,
        truncated=truncated,
    )


def _escape_sample(data: bytes) -> str:
    """Kanıt dizisi için bayt kesidini kaçışlı düz metne çevirir."""
    out: list[str] = []
    for byte in data:
        if byte in (0x5C, 0x22):  # '\\' ve '"'
            out.append("\\" + chr(byte))
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def _write_evidence_text(
    origin: str, label: str, capture: WriteCapture, *, target: str = ""
) -> str:
    """Yazma kanıtını kararlı dize biçimine çevirir.

    'strace <pid|main> <write|writev|exec-output> [<hedef>] bytes=...
    sha256=... [truncated] sample="..."' — sha256 ve sample görünen
    kesit üzerindir, bytes dönüş değerinden gerçek miktardır.
    """
    digest = hashlib.sha256(capture.visible).hexdigest()
    head = f"strace {origin} {label}"
    if target:
        head += f" {target}"
    parts = [head, f"bytes={capture.actual}", f"sha256={digest}"]
    if capture.truncated:
        parts.append("truncated")
    parts.append(f'sample="{_escape_sample(capture.visible[:_WRITE_SAMPLE_MAX])}"')
    return " ".join(parts)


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


# --------------------------------------------------------------------------- #
# Akış işleme: satırlar arası durum (exec-çıktı atfı)
# --------------------------------------------------------------------------- #


@dataclass
class SensorResult:
    """strace akışının tek geçişlik sonucu: yetenekler + kanıtlar."""

    observed: list[Capability] = field(default_factory=list)
    evidence: dict[tuple[str, str], list[str]] = field(default_factory=dict)


def collect_strace(
    lines: Iterable[str],
    *,
    base: str = SERVER_CWD,
    host_map: Mapping[str, str] | None = None,
) -> SensorResult:
    """Satır akışını tek geçişte işler (saf, G/Ç'siz).

    parse_strace_line'dan farkı satırlar arası durumdur: execve yapmış
    çocuk pid'nin dosya OLMAYAN fd'lere (boru/soket) yazmaları exec-çıktı
    kanıtına dönüşür ve o pid'nin proc.exec yeteneğine bağlanır. Ana
    sürecin kendi protokol yazmaları (ör. fd 1'e JSON-RPC) ne fs.write ne
    exec-output üretir; execve yapmamış çocukların boru yazmaları da
    üretmez. Aynı kanıt dizeleri yinelenmez.

    Bilinen sınır: pid çıkış satırları -qq ile bastırıldığından, uç
    durumda pid yeniden kullanımı eski exec atfını taşıyabilir.
    """
    result = SensorResult()
    exec_targets: dict[str, str] = {}  # pid -> exec edilen binary adı

    for line in lines:
        parts = _split_line(line)
        if parts is None:
            continue
        pid, syscall, args, retval = parts
        origin = pid if pid is not None else "main"

        parsed = _parse_parts(pid, syscall, args, retval, base=base, host_map=host_map or {})
        if parsed is not None:
            capability, evidence = parsed
            _record(result, capability, evidence)
            # Atıf yalnızca BAŞARILI execve'ye: başarısız denemeden sonra
            # orijinal program olarak devam eden pid, çalışmamış binary'ye
            # çıktı atfedilmesin (execve başarıda hep 0 döner).
            if capability.kind == "proc.exec" and pid is not None and retval.strip() == "0":
                exec_targets[pid] = capability.target
            continue

        # Dosya olmayan fd'ye yazma: exec-çıktı yalnızca execve YAPMIŞ
        # pid'ye atanır (ana süreç ve exec'siz çocuklar dışlanır).
        if syscall in ("write", "writev") and pid is not None:
            capture = _capture_write(args, retval)
            if capture is None or capture.is_file:
                continue
            binary = exec_targets.get(pid)
            if binary is None:
                continue
            _append_evidence(
                result.evidence,
                ("proc.exec", binary),
                _write_evidence_text(origin, "exec-output", capture),
            )

    return result


def _record(result: SensorResult, capability: Capability, evidence: str) -> None:
    """Yeteneği ve kanıtını kaydeder; özdeş kanıtları yinelenmez."""
    if capability not in result.observed:
        result.observed.append(capability)
    _append_evidence(result.evidence, (capability.kind, capability.target), evidence)


# Anahtar başına kanıt üst sınırı: kötü niyetli artefakt farklı içerikli
# yazmalarla kanıt listesini (ve manifesti) şişiremesin — denetçinin
# kendisi korunur. Taşan benzersiz kanıtlar tek işaretçiye iner.
_EVIDENCE_MAX_PER_KEY = 64
_EVIDENCE_OVERFLOW_MARKER = (
    "strace-akis-siniri: benzersiz kanıt sınırı aşıldı, taşanlar kırpıldı"
)


def _append_evidence(
    evidence: dict[tuple[str, str], list[str]], key: tuple[str, str], item: str
) -> None:
    """Kanıtı ekler; özdeşleri yinelenmez, anahtar başına sınırlanır."""
    entries = evidence.setdefault(key, [])
    if item in entries:
        return
    if len(entries) < _EVIDENCE_MAX_PER_KEY:
        entries.append(item)
    elif not entries[-1].startswith("strace-akis-siniri:"):
        entries.append(_EVIDENCE_OVERFLOW_MARKER)


def parse_strace_line(
    line: str,
    *,
    base: str = SERVER_CWD,
    host_map: Mapping[str, str] | None = None,
) -> tuple[Capability, str] | None:
    """Tek strace satırını (capability, kanıt)a çevirir; ilgisizse None.

    Kanıt kısa ve kararlıdır: "strace <pid|main> <syscall>". write/writev
    satırları içerik kanıtı (bytes/sha256/sample), execve satırları argv
    örneği taşır. Ayrıntılı ham satır manifest'e değil, hata ayıklamaya aittir.
    """
    parts = _split_line(line)
    if parts is None:
        return None
    pid, syscall, args, retval = parts
    return _parse_parts(pid, syscall, args, retval, base=base, host_map=host_map or {})


def _parse_parts(
    pid: str | None,
    syscall: str,
    args: str,
    retval: str,
    *,
    base: str,
    host_map: Mapping[str, str],
) -> tuple[Capability, str] | None:
    """Ayrılmış bir strace satırını (capability, kanıt)a çevirir."""
    origin = pid if pid is not None else "main"

    if syscall in ("write", "writev"):
        # Dosya fd'sine yazma: fs.write + içerik kanıtı. Dosya olmayan
        # fd'ler (boru/soket) burada yetenek üretmez; exec atfı
        # collect_strace'ın işidir (satırlar arası durum gerekir).
        capture = _capture_write(args, retval)
        if capture is None or not capture.is_file:
            return None
        # Süsleme yolu da openat yolu gibi kaçış ayıklamasından geçer:
        # aynı dosya iki farklı hedefe inmesin.
        normalized = _normalize_path(_unquote(capture.decoration), base)
        if normalized is None or _is_runtime_noise(normalized):
            return None
        capability = Capability(kind="fs.write", target=normalized)  # type: ignore[arg-type]
        return capability, _write_evidence_text(origin, syscall, capture, target=normalized)

    capability: Capability | None = None
    evidence = f"strace {origin} {syscall}"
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
        argv = _exec_argv(args)
        if capability is not None and argv:
            evidence = f"strace {origin} execve argv={argv}"
    elif syscall == "connect":
        capability = _connect_capability(args, host_map)
    elif syscall == "bind":
        capability = _bind_capability(args)
    elif syscall == "sendto":
        # Yalnız port 53 (DNS) paketleri yetenek üretir; öteki UDP yok sayılır.
        capability = _dns_query_capability(args)

    if capability is None:
        return None
    return capability, evidence
