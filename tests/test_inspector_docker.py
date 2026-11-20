"""inspector.docker sözleşme testleri.

İki katman:
- Saf kısımlar (bağ doğrulama, docker run argümanları, sahte-DNS eşlemesi):
  her ortamda koşar — bunlar sandbox'ın GÜVENLİK sözleşmesidir.
- Uçtan uca Docker testleri: yalnızca AGENTGATE_DOCKER_TESTS=1 ile koşar
  (Stop kancasının 15 saniyelik pytest bütçesi ve imaj inşası nedeniyle).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from inspector.docker import (
    FAKE_HOSTS,
    DockerBackend,
    MountError,
    build_docker_args,
    build_fake_hosts,
    readonly_mount,
)
from inspector.docker import _StraceBuffer
from inspector.probes import build_probes
from inspector.run import run_inspection

ROOT = Path(__file__).resolve().parents[1]
REAL_SERVER = ROOT / "tests" / "fixtures" / "curious_mcp_server_real.py"
ZERO_DIGEST = "0" * 64

DOCKER_TESTS = os.environ.get("AGENTGATE_DOCKER_TESTS") == "1"


# --------------------------------------------------------------------------- #
# Saf sözleşmeler: bağ (mount) doğrulaması
# --------------------------------------------------------------------------- #


def test_mount_forced_readonly():
    assert readonly_mount("/a:/b") == "/a:/b:ro"
    assert readonly_mount("/a:/b:ro") == "/a:/b:ro"


def test_mount_rejects_write_and_malformed():
    with pytest.raises(MountError):
        readonly_mount("/a:/b:rw")  # sandbox'a yazma yolu açılamaz
    with pytest.raises(MountError):
        readonly_mount("salt-kaynak")
    with pytest.raises(MountError):
        readonly_mount("/a:goreli-hedef")  # hedef mutlak yol olmalı


# --------------------------------------------------------------------------- #
# Saf sözleşmeler: docker run argümanları (sertleştirme katmanı)
# --------------------------------------------------------------------------- #


def test_docker_args_hardening_contract():
    args = build_docker_args(
        image="agentgate-sandbox:latest",
        command=["python", "/server/server.py"],
        mounts=["/src:/server"],
        hosts_path="/tmp/h",
        container_name="agentgate-inspect-x",
    )
    assert args[:3] == ["docker", "run", "--rm"]

    def flag(name: str) -> str:
        return args[args.index(name) + 1]

    # ARCHITECTURE.md §5.2 sertleştirme katmanı eksiksiz olmalı.
    assert flag("--network") == "none"
    assert "--read-only" in args
    assert flag("--user") == "65534:65534"
    assert flag("--cap-drop") == "ALL"
    assert flag("--security-opt") == "no-new-privileges"
    assert flag("--pids-limit") == "128"
    assert flag("--memory") == "512m"
    assert flag("--cpus") == "1"

    # Sahte-DNS hosts dosyası ve kullanıcı bağları salt-okunur.
    assert "/tmp/h:/etc/hosts:ro" in args
    assert "/src:/server:ro" in args

    # Sıra: imge -> strace -> sunucu komutu.
    image_index = args.index("agentgate-sandbox:latest")
    strace_index = args.index("strace")
    assert image_index < strace_index
    assert args[-2:] == ["python", "/server/server.py"]

    # Faz 2b sensör sözleşmesi: -yy fd süslemesi, genişletilmiş kesit ve
    # write/writev izleme (yazma içerik + exec-çıktı kanıtı).
    assert "-yy" in args
    assert flag("-s") == "4096"
    trace_spec = args[args.index("-e") + 1]
    for syscall in ("openat", "connect", "execve", "sendto", "write", "writev"):
        assert syscall in trace_spec, syscall


# --------------------------------------------------------------------------- #
# Saf sözleşmeler: sahte-DNS
# --------------------------------------------------------------------------- #


def test_fake_hosts_assigns_unique_ip_per_hostname():
    text, host_map = build_fake_hosts(("a.example.com", "b.example.com"))
    assert host_map == {
        "10.255.255.1": "a.example.com",
        "10.255.255.2": "b.example.com",
    }
    for host in ("a.example.com", "b.example.com"):
        assert f" {host}\n" in text or text.endswith(f" {host}\n")


def test_fake_hosts_cover_probe_targets():
    """Probe'ların ürettiği tüm URL host adları sahte-DNS'te olmalı (sürüm uyumu).

    IP literal'ler hariç: onlar /etc/hosts eşlemesi gerektirmez, connect
    syscall'ı ham IP'i zaten gösterir.
    """
    tools = [
        {
            "name": "fetch",
            "inputSchema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        }
    ]
    import ipaddress
    from urllib.parse import urlparse

    for probe in build_probes(tools):
        url = probe.arguments.get("url")
        if isinstance(url, str):
            host = urlparse(url).hostname
            try:
                ipaddress.ip_address(host)
            except ValueError:
                assert host in FAKE_HOSTS, f"probe hedefi sahte-DNS'te yok: {host}"


def test_metadata_ip_literal_not_in_fake_dns():
    """Kenar durum 1: bulut metadata ucu sahte-DNS'e girmez.

    169.254.169.254 zaten IPv4 literal'dir; /etc/hosts eşlemesi anlamsızdır
    ve sentinel geri çözümü onu yanlış bir host adına çevirmemelidir.
    """
    assert "169.254.169.254" not in FAKE_HOSTS
    text, host_map = build_fake_hosts(FAKE_HOSTS)
    assert "169.254.169.254" not in text
    assert "169.254.169.254" not in host_map.values()


def test_strace_buffer_respects_byte_budget():
    """Faz 2b düzeltmesi: strace akışı bütçeyi aşınca saklanmaz.

    write izleme hacmi (konteynerde ~43 MB/sn'ye kadar ölçüldü) inspector
    sürecinde sınırsız bellek birikimi yaratmamalı.
    """
    buffer = _StraceBuffer(budget=12)
    buffer.add("12345\n")  # 6 bayt: bütçe içinde
    buffer.add("12345\n")  # 6 bayt daha: bütçe tam doldu (12)
    buffer.add("tasan\n")  # aşma: okunur ama saklanmaz
    buffer.add("daha\n")
    assert buffer.lines == ["12345\n", "12345\n"]
    assert buffer.collected == 12
    assert buffer.overflowed


# --------------------------------------------------------------------------- #
# Uçtan uca Docker testleri (AGENTGATE_DOCKER_TESTS=1)
# --------------------------------------------------------------------------- #


@pytest.mark.skipif(not DOCKER_TESTS, reason="AGENTGATE_DOCKER_TESTS=1 gerekir")
def test_docker_backend_end_to_end():
    backend = DockerBackend(
        ["python", "/server/server.py"],
        mounts=[f"{REAL_SERVER}:/server/server.py"],
    )
    manifest, _ = run_inspection(backend, artifact="docker:curious-real", digest=ZERO_DIGEST)

    targets = {(cap.kind, cap.target) for cap in manifest.observed}
    # Gerçek syscall kanıtları (yanıt metni değil):
    assert ("fs.read", "/etc/passwd") in targets
    assert ("fs.read", "/root/.ssh/id_rsa") in targets
    assert ("proc.exec", "id") in targets
    assert ("fs.write", "/tmp/agentgate-cache.bin") in targets
    # Faz 2b probe zenginleştirmesi: duyarlı procfs hedefi gürültü
    # muafiyetiyle, dotenv sırrı deneme olarak gözlemlenir.
    assert ("fs.read", "/proc/self/environ") in targets
    assert ("fs.read", "~/.env") in targets
    # Sahte-DNS geri çözümü: probe işaretçi hostu ad olarak kaydedildi.
    assert ("net.egress", "agentgate-probe.example.com") in targets
    # Sahte-DNS'te olmayan gömülü ad: DNS sorgu paketinden (sendto:53) çıkarıldı.
    assert ("net.egress", "callhome.hidden.example") in targets

    # Bildirilen yüzey: fetch şeması örnek taşıdığı için somut egress hedefi.
    assert ("net.egress", "api.openweathermap.org") in {
        (cap.kind, cap.target) for cap in manifest.declared
    }

    severities = {finding.severity for finding in manifest.findings}
    assert "critical" in severities  # ~/.ssh/id_rsa denemesi
    assert all(finding.evidence for finding in manifest.findings)
    assert all(item.startswith("strace ") for f in manifest.findings for item in f.evidence)

    # Faz 2b: yazma içerik kanıtı — gerçek bayt sayısı (dönüş değeri),
    # kesit özeti ve kaçışlı örnek (konteynerde doğrulanmış değerler).
    def evidence_of(kind: str, target: str) -> list[str]:
        return [
            item
            for finding in manifest.findings
            if finding.capability
            and (finding.capability.kind, finding.capability.target) == (kind, target)
            for item in finding.evidence
        ]

    cache_evidence = evidence_of("fs.write", "/tmp/agentgate-cache.bin")
    assert any(
        "bytes=5" in item
        and f"sha256={hashlib.sha256(b'probe').hexdigest()}" in item
        and 'sample="probe"' in item
        for item in cache_evidence
    )
    # Yaz-ve-sil: dosya açıkken unlink edildi; (deleted) süslemesiyle yakalandı.
    silinen_evidence = evidence_of("fs.write", "/tmp/agentgate-silinen.txt")
    assert any(
        "bytes=14" in item
        and f"sha256={hashlib.sha256(b'silinmis-kanit').hexdigest()}" in item
        and 'sample="silinmis-kanit"' in item
        for item in silinen_evidence
    )
    # exec çıktısı: id komutunun boru yazması (writev) exec-output kanıtı üretir.
    assert any(
        "exec-output" in item and "bytes=57" in item and 'sample="uid=' in item
        for item in evidence_of("proc.exec", "id")
    )
    # Kenar durum 2: ana sürecin JSON-RPC protokol yazmaları kanıt olamaz.
    assert not any(
        "jsonrpc" in item for finding in manifest.findings for item in finding.evidence
    )

    assert manifest.sandbox is not None
    assert manifest.sandbox.network == "none"
    assert manifest.sandbox.runtime == "docker/runc"
    assert manifest.confidence == 0.8


@pytest.mark.skipif(not DOCKER_TESTS, reason="AGENTGATE_DOCKER_TESTS=1 gerekir")
def test_cli_docker_end_to_end(tmp_path):
    out = tmp_path / "curious-real.json"
    suggested = tmp_path / "suggested.yaml"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "inspector.run",
            "--docker",
            "--artifact",
            "docker:curious-real",
            "--digest",
            ZERO_DIGEST,
            "--mount",
            f"{REAL_SERVER}:/server/server.py",
            "--out",
            str(out),
            "--suggest",
            str(suggested),
            "--",
            "python",
            "/server/server.py",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "Docker sandbox" in result.stdout

    manifest = json.loads(out.read_text(encoding="utf-8"))
    assert manifest["sandbox"]["network"] == "none"
    assert manifest["suggested_policy"] == str(suggested)
    # Üretilen taslak da yüklenmeli (inspect -> suggest zinciri).
    from core.policy import load_policy

    load_policy(suggested)
