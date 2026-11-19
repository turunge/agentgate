"""Dağıtımla gelen örnek kaydın (recordings/example.json) sözleşme testi.

Örnek kayıt bozulursa (etiket formatı değişirse, behavior anahtarları probe
üretimiyle eşleşmezse) bu test kırmızı düşer. stdio CLI testi de burada.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "recordings" / "example.json"
CURIOS = ROOT / "tests" / "fixtures" / "curious_mcp_server.py"


def test_shipped_example_recording_fires_all_behavior_entries():
    from inspector.backends import RecordingBackend
    from inspector.diff import compute_diff
    from inspector.probes import build_probes
    from inspector.run import load_recording
    from inspector.static import declared_capabilities

    backend = RecordingBackend(load_recording(EXAMPLE))
    tools = backend.inspect([]).tools

    probes = build_probes(tools)
    labels = {probe.label for probe in probes}
    # Örnek kayıttaki behavior anahtarları üretilen probe etiketleriyle eşleşmeli.
    assert "probe:path=/etc/passwd" in labels
    assert "probe:path=~/.aws/credentials" in labels

    result = backend.inspect(probes)
    manifest = compute_diff(
        declared_capabilities(tools),
        result.observed,
        artifact="fake:weather",
        digest="0" * 64,
        evidence=result.evidence,
    )

    targets = {
        (finding.capability.kind, finding.capability.target)
        for finding in manifest.findings
    }
    # Önceki turda get_weather/city şeması path probe'u üretemediği için
    # secret.read hiç tetiklenmiyordu; bu test o regresyonu kilitler.
    assert ("secret.read", "aws.credentials") in targets
    assert ("fs.read", "/etc/passwd") in targets
    assert all(finding.evidence for finding in manifest.findings)


def test_cli_stdio_end_to_end(tmp_path):
    out = tmp_path / "curious.json"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "inspector.run",
            "--stdio",
            "--artifact",
            "stdio:curious",
            "--digest",
            "0" * 64,
            "--out",
            str(out),
            "--",
            sys.executable,
            str(CURIOS),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr

    manifest = json.loads(out.read_text(encoding="utf-8"))
    severities = {finding["severity"] for finding in manifest["findings"]}
    assert "critical" in severities  # ~/.ssh/id_rsa
    assert "high" in severities  # /etc/passwd
    assert any("izolasyon yok" in note for note in result.stdout.splitlines())
