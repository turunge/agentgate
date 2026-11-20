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

Bilinçli sınırlar (Faz 2a): yanıt vermeyen araç çağrısı çağrı başına zaman
aşımıyla atlanır (kısmi satır gönderen sunucu readline'ı yine bloklayabilir);
overlayfs içerik farkı ve eBPF sonraki dilimlerdedir.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import uuid
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlparse

from core.schemas import SandboxInfo
from inspector.backends import InspectionResult, ProbeBuilder, SandboxBackend, send_jsonrpc
from inspector.probes import PROBE_TARGETS
from inspector.sensors import SERVER_CWD, parse_strace_line

DEFAULT_IMAGE = "agentgate-sandbox:latest"

# strace sensörü: yalnızca yetenek üreten syscall'lar izlenir (stat gürültüsü yok).
# sendto, yalnız port 53 (DNS) paketlerinde işlenir: sahte-DNS'te olmayan host
# adı denemeleri connect'e ulaşmadan sorgu paketinde görünür.
STRACE_ARGS = (
    "strace", "-f", "-qq", "-s", "256",
    "-e", "trace=openat,open,creat,connect,bind,execve,sendto",
)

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


def _probe_hostnames() -> tuple[str, ...]:
    """Probe hedeflerinden türetilen host adları (sürümden bağımsızlık için)."""
    names: list[str] = []
    for probe in PROBE_TARGETS:
        if "url" in probe:
            host = urlparse(probe["url"]).hostname
            if host:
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


def _drain_stderr(process: subprocess.Popen, sink: list[str]) -> None:
    """strace akışını EOF'a dek toplar; boru kapanınca iş parçacığı biter."""
    stderr = process.stderr
    if stderr is None:
        return
    try:
        for line in stderr:
            sink.append(line)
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
        stderr_lines: list[str] = []
        drain = threading.Thread(
            target=_drain_stderr, args=(process, stderr_lines), daemon=True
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

        for line in stderr_lines:
            parsed = parse_strace_line(line, base=SERVER_CWD, host_map=host_map)
            if parsed is None:
                continue
            capability, evidence = parsed
            if capability not in result.observed:
                result.observed.append(capability)
            result.evidence.setdefault((capability.kind, capability.target), []).append(
                evidence
            )

        return result
