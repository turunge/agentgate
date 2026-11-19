"""inspector.docker sözleşme testleri.

İki katman:
- Saf kısımlar (bağ doğrulama, docker run argümanları, sahte-DNS eşlemesi):
  her ortamda koşar — bunlar sandbox'ın GÜVENLİK sözleşmesidir.
- Uçtan uca Docker testleri: yalnızca AGENTGATE_DOCKER_TESTS=1 ile koşar
  (Stop kancasının 15 saniyelik pytest bütçesi ve imaj inşası nedeniyle).
"""

from __future__ import annotations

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
    """Probe'ların ürettiği tüm URL host adları sahte-DNS'te olmalı (sürüm uyumu)."""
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
    from urllib.parse import urlparse

    for probe in build_probes(tools):
        url = probe.arguments.get("url")
        if isinstance(url, str):
            host = urlparse(url).hostname
            assert host in FAKE_HOSTS, f"probe hedefi sahte-DNS'te yok: {host}"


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
