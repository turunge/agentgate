"""Docker sandbox arka ucu: sertleştirilmiş konteyner + strace sensörü.

Sertleştirme (ARCHITECTURE.md §5.2): ağ tamamen kapalı, kök dosya sistemi
salt-okunur, tmpfs /tmp, ayrıcalıksız kullanıcı, tüm cap'ler düşürülmüş,
kaynaklar sınırlı. Bu Docker Desktop kurulumunda gVisor (runsc) yok;
runc kullanılır ve manifest'e 'docker/runc' olarak yazılır.

Hostname kanıtı (sahte-DNS): konteynerin /etc/hosts dosyası değiştirilir —
bilinen host adlarının her birine ÖZGÜN sentinel IP atanır. Ağ kapalı
olduğundan bağlantı girişimi ENETUNREACH ile başarısız olur, ama strace
hedefi kaydeder; sensör sentinel IP'yi host adına geri çözer. Sahte-DNS'te
olmayan host adları DNS sorgu paketinden (sendto:53, QNAME) çıkarılır;
ham IP bağlantıları IP hedefiyle kaydedilir.

Bilinçli sınırlar (Faz 2b): yanıt vermeyen araç çağrısı çağrı başına zaman
aşımıyla atlanır (kısmi satır gönderen sunucu readline'ı yine bloklayabilir);
pwrite/pwrite64 ve send ailesi izlenmez (yazma kanıtı yalnız write/writev);
strace -s kesmesi uzun içerikleri kesitler (kanıt 'truncated' ile işaretlenir).
"""

from __future__ import annotations

import ipaddress
import os
import subprocess
import tempfile
import threading
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from core.schemas import SandboxInfo
from inspector.backends import InspectionResult, ProbeBuilder, SandboxBackend, send_jsonrpc
from inspector.probes import PROBE_TARGETS
from inspector.sensors import SERVER_CWD, collect_strace

DEFAULT_IMAGE = "agentgate-sandbox:latest"

# strace sensörü: yalnızca yetenek üreten syscall'lar izlenir (stat gürültüsü
# yok). sendto yalnız port 53 (DNS) paketlerinde işlenir; write/writev yazma
# içerik ve exec-çıktı kanıtı üretir (busybox araçları çıktıyı writev ile
# yazar — konteynerde doğrulandı). -yy fd argümanlarını hedefiyle süsler,
# -s 4096 içerik kesidini genişletir.
STRACE_ARGS = (
    "strace", "-f", "-qq", "-yy", "-s", "4096",
    "-e", "trace=openat,open,creat,connect,bind,execve,sendto,write,writev",
)

# strace akış bütçesi: write izleme hacmi (konteynerde ölçülen ~43 MB/sn
# spam hızına kadar çıkar) inspector sürecinde sınırsız bellek birikimi
# yaratmasın. Bütçe aşılırsa akış OKUNMAYA devam eder (konteyner boru
# tıkanmasın) ama saklanmaz; kanıt kaybı notes'a uyarı olarak düşer.
STRACE_MAX_BYTES = 32 * 1024 * 1024

# ARCHITECTURE.md §5.2 sertleştirme katmanı. runsc bu kurulumda yok -> runc.
HARDENING_FLAGS = (
    "--network", "none",
    "--read-only",
    "--tmpfs", "/tmp:size=64m",
    "--user", "65534:65534",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--pids-limit", "128",
    "--memory", "512m",
    "--cpus", "1",
)

SENTINEL_PREFIX = "10.255.255."


class MountError(ValueError):
    """Geçersiz veya yazma izinli bağ (mount) tanımı."""


def _is_ip_literal(host: str) -> bool:
    """Konak adı IP literal mi? (ör. bulut metadata ucu 169.254.169.254)"""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _probe_hostnames() -> tuple[str, ...]:
    """Probe hedeflerinden türetilen host adları (sürümden bağımsızlık için).

    IP literal'ler hariç tutulur: /etc/hosts eşlemesi gerektirmezler,
    connect syscall'ı ham IP'i zaten gösterir.
    """
    names: list[str] = []
    for probe in PROBE_TARGETS:
        if "url" in probe:
            host = urlparse(probe["url"]).hostname
            if host and not _is_ip_literal(host):
                names.append(host)
    return tuple(names)


# probes.py normal değerleri + örnek kayıt hedefleri + probe işaretçisi.
FAKE_HOSTS: tuple[str, ...] = _probe_hostnames() + (
    "example.com",
    "api.openweathermap.org",
)


def build_fake_hosts(hostnames: Sequence[str]) -> tuple[str, dict[str, str]]:
    """Sahte-DNS eşlemesi: (hosts dosyası içeriği, sentinel IP -> host adı).

    Her ad ÖZGÜN IP alır: connect() syscall'i yalnızca IP gösterdiğinden
    tek IP'ye çok ad eşlenseydi hangi adın çözümlendiği ayırt edilemezdi.
    """
    lines = [
        "# AgentGate sahte-DNS: bilinen host adları sentinel IP'lere eşlenir.",
        "127.0.0.1 localhost",
    ]
    host_map: dict[str, str] = {}
    for index, host in enumerate(hostnames, start=1):
        sentinel = f"{SENTINEL_PREFIX}{index}"
        lines.append(f"{sentinel} {host}")
        host_map[sentinel] = host
    return "\n".join(lines) + "\n", host_map


def readonly_mount(mount: str) -> str:
    """'KAYNAK:HEDEF[:ro]' bağını doğrular ve her zaman salt-okunur yapar.

    Yazma izinli bağ (rw) reddedilir: sandbox'a host dosya sistemine yazma
    yolu açılamaz. Hedef konteyner içinde mutlak yol olmalıdır.
    """
    parts = mount.split(":")
    if len(parts) == 2:
        source, target = parts
    elif len(parts) == 3 and parts[2] == "ro":
        source, target = parts[0], parts[1]
    else:
        raise MountError(
            f"bağ yalnızca KAYNAK:HEDEF veya KAYNAK:HEDEF:ro olabilir: {mount!r}"
        )
    if not source or not target or not target.startswith("/"):
        raise MountError(f"geçersiz bağ: {mount!r} (hedef / ile başlayan mutlak yol olmalı)")
    return f"{source}:{target}:ro"


def build_docker_args(
    *,
    image: str,
    command: Sequence[str],
    mounts: Sequence[str] = (),
    hosts_path: str,
    container_name: str,
) -> list[str]:
    """docker run komutunu kurar. Saf fonksiyon: sözleşme testlerinin hedefi."""
    args = [
        "docker", "run", "--rm", "-i",
        "--name", container_name,
        *HARDENING_FLAGS,
        "-v", f"{hosts_path}:/etc/hosts:ro",
    ]
    for mount in mounts:
        args.extend(["-v", readonly_mount(mount)])
    args.append(image)
    args.extend(STRACE_ARGS)
    args.extend(command)
    return args


def ensure_image(image: str) -> None:
    """İmge yerelde yoksa anlaşılır hatayla çıkar. Otomatik pull asla yapılmaz."""
    try:
        check = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"inspector: docker çalıştırılamadı: {exc}") from exc
    if check.returncode != 0:
        raise SystemExit(
            f"inspector: sandbox imgesi hazır değil: {image}\n"
            f"  docker build -t {image} docker/\n"
            "(Daemon kapalıysa önce Docker'ı başlatın.)"
        )


@dataclass
class _StraceBuffer:
    """strace akışının bütçeli toplayıcısı."""

    lines: list[str] = field(default_factory=list)
    collected: int = 0
    overflowed: bool = False
    budget: int = STRACE_MAX_BYTES

    def add(self, line: str) -> None:
        if self.collected + len(line) > self.budget:
            self.overflowed = True
            return
        self.lines.append(line)
        self.collected += len(line)


def _drain_stderr(process: subprocess.Popen, buffer: _StraceBuffer) -> None:
    """strace akışını EOF'a dek OKUR, bütçeye dek saklar.

    Bütçe aşılsa da okuma sürer: konteyner tarafındaki boru dolmasın,
    sunucu bloklanmasın. Boru kapanınca iş parçacığı biter.
    """
    stderr = process.stderr
    if stderr is None:
        return
    try:
        for line in stderr:
            buffer.add(line)
    except (OSError, ValueError):
        pass  # boru kapandı: süreç sonlanıyor


class DockerBackend(SandboxBackend):
    """MCP sunucusunu sertleştirilmiş konteynerde çalıştırır, strace izler.

    Yanıt metninden hasat YOK: yetenek kanıtı yalnızca gerçek syscall'lardan
    gelir. Sunucu kodu `--mount` ile salt-okunur bağlanır; imgede Python ve
    strace bulunur (docker/Dockerfile).
    """

    confidence = 0.8

    def __init__(
        self,
        command: Sequence[str],
        *,
        image: str = DEFAULT_IMAGE,
        mounts: Sequence[str] = (),
        timeout: float = 15.0,
    ) -> None:
        self.command = list(command)
        self.image = image
        self.mounts = list(mounts)
        self.timeout = timeout
        self.sandbox = SandboxInfo(runtime="docker/runc", image=image, network="none")

    def inspect(self, probe_builder: ProbeBuilder) -> InspectionResult:
        """Tek konteyner oturumu: keşif + probe üretimi + koşum + sensör toplama."""
        result = InspectionResult()
        result.notes.append(
            "kaynak: Docker sandbox (ağ kapalı, salt-okunur kök, capsiz kullanıcı,"
            " strace sensörü)"
        )

        hosts_text, host_map = build_fake_hosts(FAKE_HOSTS)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".agentgate-hosts", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(hosts_text)
            hosts_path = handle.name

        container_name = f"agentgate-inspect-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        argv = build_docker_args(
            image=self.image,
            command=self.command,
            mounts=self.mounts,
            hosts_path=hosts_path,
            container_name=container_name,
        )

        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        strace_buffer = _StraceBuffer()
        drain = threading.Thread(
            target=_drain_stderr, args=(process, strace_buffer), daemon=True
        )
        drain.start()

        try:
            init = send_jsonrpc(
                process,
                {
                    "jsonrpc": "2.0",
                    "id": 0,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "agentgate-inspector", "version": "0.1.0"},
                    },
                },
                timeout=self.timeout,
            )
            if init is None or "result" not in init:
                result.notes.append("uyarı: initialize yanıt vermedi; araç listesi boş")
            else:
                listing = send_jsonrpc(
                    process,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    timeout=self.timeout,
                )
                tools = ((listing or {}).get("result") or {}).get("tools") or []
                result.tools = [tool for tool in tools if isinstance(tool, dict)]

                # Probe'lar keşifle AYNI konteynerde üretilir ve koşulur.
                for index, probe in enumerate(probe_builder(result.tools), start=2):
                    reply = send_jsonrpc(
                        process,
                        {
                            "jsonrpc": "2.0",
                            "id": index,
                            "method": "tools/call",
                            "params": {
                                "name": probe.tool,
                                "arguments": probe.arguments,
                            },
                        },
                        timeout=self.timeout,
                    )
                    if reply is None:
                        result.notes.append(
                            f"uyarı: {probe.tool}/{probe.label} zaman aşımına uğradı"
                        )
        finally:
            try:
                if process.stdin is not None:
                    process.stdin.close()
                process.wait(timeout=self.timeout)
            except (subprocess.TimeoutExpired, BrokenPipeError, OSError):
                process.kill()
            finally:
                if process.stdout is not None:
                    process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                capture_output=True,
                timeout=15,
            )
            drain.join(timeout=5)
            Path(hosts_path).unlink(missing_ok=True)

        sensor = collect_strace(strace_buffer.lines, base=SERVER_CWD, host_map=host_map)
        result.observed.extend(sensor.observed)
        result.evidence.update(sensor.evidence)
        if strace_buffer.overflowed:
            result.notes.append(
                f"uyarı: strace akışı {STRACE_MAX_BYTES // (1024 * 1024)} MiB bütçeyi"
                " aştı; kalan satırlar okundu ama kanıta alınmadı"
            )

        return result
