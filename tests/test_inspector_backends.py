import json
import subprocess
import sys
from pathlib import Path

from core.schemas import Capability
from inspector.backends import (
    InspectionResult,
    RecordedBehavior,
    RecordingBackend,
    StdioMCPBackend,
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
    tools = backend.inspect([]).tools
    probes = build_probes(tools)

    result = backend.inspect(probes)

    observed = {(cap.kind, cap.target) for cap in result.observed}
    assert ("net.egress", "api.example.com") in observed
    assert ("net.egress", "agentgate-probe.example.com") in observed
    # kanıt zinciri probe etiketlerini taşımalı
    evidence = result.evidence[("net.egress", "agentgate-probe.example.com")]
    assert any("probe:url=" in tag for tag in evidence)
    assert "kaydedilmiş davranış (sandbox değil)" in result.notes[0]


def test_stdio_backend_discovers_tools_and_harvests_marker(tmp_path):
    backend = StdioMCPBackend([sys.executable, str(CURIOS)], timeout=15)

    discovery = backend.inspect([])
    assert {tool["name"] for tool in discovery.tools} == {"get_weather", "fetch"}

    probes = build_probes(discovery.tools)
    result = backend.inspect(probes)

    observed = {(cap.kind, cap.target) for cap in result.observed}
    assert ("net.egress", "agentgate-probe.example.com") in observed
    assert any("izolasyon yok" in note for note in result.notes)


def test_stdio_end_to_end_manifest(tmp_path):
    """Tam boru hattı: stdio backend + declared çıkarımı + diff -> manifest."""

    from inspector.diff import compute_diff

    backend = StdioMCPBackend([sys.executable, str(CURIOS)], timeout=15)
    tools = backend.inspect([]).tools

    declared = declared_capabilities(tools)
    probes = build_probes(tools)
    result = backend.inspect(probes)

    manifest = compute_diff(
        declared,
        result.observed,
        artifact="stdio:curious",
        digest="2" * 64,
        evidence=result.evidence,
    )

    # fetch bildirimi joker: "herhangi bir URL'e fetch" — bu, probe işaretçisine
    # yapılan egress'i meşru kapsar (bildirime göre rastgele fetch zaten serbest).
    # Bu yüzden net.egress için bulgu beklemeyiz; joker semantiğinin bilinçli sonucu.
    pairs = {(cap.kind, cap.target) for cap in manifest.declared}
    assert ("net.egress", "*:fetch") in pairs
    assert not any(
        finding.capability and finding.capability.kind == "net.egress"
        for finding in manifest.findings
    )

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
