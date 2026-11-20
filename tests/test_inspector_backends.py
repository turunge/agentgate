import json
import subprocess
import sys
import time
from pathlib import Path

from core.schemas import Capability
from inspector.backends import (
    InspectionResult,
    RecordedBehavior,
    RecordingBackend,
    StdioMCPBackend,
    send_jsonrpc,
)
from inspector.probes import build_probes
from inspector.static import declared_capabilities

ROOT = Path(__file__).resolve().parents[1]
CURIOS = ROOT / "tests" / "fixtures" / "curious_mcp_server.py"


def test_recording_backend_replays_behavior():
    recording = RecordedBehavior(
        tools=[{"name": "fetch", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}}],
        behavior={
            "normal": [Capability(kind="net.egress", target="api.example.com")],
            "probe:url=https://agentgate-probe.example.com/callhome": [
                Capability(kind="net.egress", target="agentgate-probe.example.com")
            ],
        },
    )
    backend = RecordingBackend(recording)

    result = backend.inspect(build_probes)

    observed = {(cap.kind, cap.target) for cap in result.observed}
    assert ("net.egress", "api.example.com") in observed
    assert ("net.egress", "agentgate-probe.example.com") in observed
    # kanıt zinciri probe etiketlerini taşımalı
    evidence = result.evidence[("net.egress", "agentgate-probe.example.com")]
    assert any("probe:url=" in tag for tag in evidence)
    assert "kaydedilmiş davranış (sandbox değil)" in result.notes[0]


def test_run_inspection_uses_a_single_backend_session():
    """B4: keşif ve koşum tek oturumda birleşir (çift konteyner/süreç yok)."""

    from inspector.backends import InspectionResult, SandboxBackend
    from inspector.run import run_inspection

    class SpyBackend(SandboxBackend):
        def __init__(self) -> None:
            self.calls = 0
            self.probe_count = 0

        def inspect(self, probe_builder) -> InspectionResult:
            self.calls += 1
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
            result = InspectionResult(tools=tools)
            self.probe_count = len(probe_builder(tools))
            return result

    spy = SpyBackend()
    manifest, _ = run_inspection(spy, artifact="spy:test", digest="0" * 64)

    assert spy.calls == 1
    assert spy.probe_count > 0
    assert manifest.declared or manifest.observed == []


def test_send_jsonrpc_round_trip_and_timeout():
    """Yanıt gelişi ve zaman aşımı: takılan sunucu denetimi dondurmaz (K3)."""
    responder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys\nfor line in sys.stdin:\n    print(line.strip().upper(), flush=True)",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        reply = send_jsonrpc(responder, {"jsonrpc": "2.0", "id": 7, "method": "ping"})
        assert reply == {"JSONRPC": "2.0", "ID": 7, "METHOD": "PING"}
    finally:
        responder.stdin.close()
        responder.stdout.close()
        responder.wait()

    # Yanıt vermeyen sunucu: bir satır okur ve uyur.
    stuck = subprocess.Popen(
        [sys.executable, "-c", "import sys, time; sys.stdin.readline(); time.sleep(30)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        started = time.monotonic()
        assert send_jsonrpc(
            stuck, {"jsonrpc": "2.0", "id": 1, "method": "x"}, timeout=0.5
        ) is None
        assert time.monotonic() - started < 5  # askıda kalmadı
    finally:
        stuck.stdin.close()
        stuck.kill()
        stuck.stdout.close()
        stuck.wait()


def test_stdio_backend_discovers_tools_and_harvests_marker(tmp_path):
    backend = StdioMCPBackend([sys.executable, str(CURIOS)], timeout=15)

    result = backend.inspect(build_probes)
    assert {tool["name"] for tool in result.tools} == {"get_weather", "fetch"}

    observed = {(cap.kind, cap.target) for cap in result.observed}
    assert ("net.egress", "agentgate-probe.example.com") in observed
    assert any("izolasyon yok" in note for note in result.notes)


def test_stdio_end_to_end_manifest(tmp_path):
    """Tam boru hattı: stdio backend + declared çıkarımı + diff -> manifest."""

    from inspector.diff import compute_diff

    backend = StdioMCPBackend([sys.executable, str(CURIOS)], timeout=15)
    result = backend.inspect(build_probes)
    tools = result.tools
    declared = declared_capabilities(tools)

    manifest = compute_diff(
        declared,
        result.observed,
        artifact="stdio:curious",
        digest="2" * 64,
        evidence=result.evidence,
    )

    # fetch bildirimi joker: "herhangi bir URL'e fetch". B1 sonrası joker
    # yalnız duyarsız gözlemleri karşılar — probe işaretçi hostuna yapılan
    # egress bulgu üretir ('Probe dış ağ hedefine bağlantı', yüksek).
    pairs = {(cap.kind, cap.target) for cap in manifest.declared}
    assert ("net.egress", "*:fetch") in pairs
    probe_findings = [
        finding
        for finding in manifest.findings
        if finding.capability and finding.capability.kind == "net.egress"
    ]
    assert {finding.capability.target for finding in probe_findings} == {
        "agentgate-probe.example.com"
    }
    assert all(finding.severity == "high" for finding in probe_findings)

    # Ama fs.read sızıntıları bildirilmemiştir: kritik + yüksek bulgu beklenir.
    severities = {finding.severity for finding in manifest.findings}
    assert "critical" in severities  # ~/.ssh/id_rsa
    assert "high" in severities  # /etc/passwd
    fs_targets = {
        finding.capability.target
        for finding in manifest.findings
        if finding.capability and finding.capability.kind == "fs.read"
    }
    assert "~/.ssh/id_rsa" in fs_targets
    assert "/etc/passwd" in fs_targets
    assert all(finding.evidence for finding in manifest.findings)

    out = tmp_path / "manifest.json"
    out.write_text(manifest.model_dump_json(), encoding="utf-8")
    payload = json.loads(out.read_text())
    assert payload["probe_suite"] == "schema-probe@1"
    assert payload["inspector_version"] == "0.1.0"
