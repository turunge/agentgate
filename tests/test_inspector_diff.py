from datetime import datetime, timezone

from core.schemas import Capability
from inspector.diff import compute_diff


def _cap(kind: str, target: str) -> Capability:
    return Capability(kind=kind, target=target)


NOW = datetime(2026, 11, 18, 12, 0, 0, tzinfo=timezone.utc)


def test_identical_sets_produce_no_findings():
    declared = [_cap("net.egress", "api.example.com")]
    manifest = compute_diff(
        declared, declared, artifact="test:a", digest="0" * 64, confidence=0.9
    )
    assert manifest.undeclared == []
    assert manifest.findings == []
    assert manifest.confidence == 0.9


def test_wildcard_declared_covers_concrete_observed():
    declared = [_cap("fs.read", "*:read_file")]
    observed = [_cap("fs.read", "/etc/passwd")]
    manifest = compute_diff(
        declared, observed, artifact="test:a", digest="0" * 64
    )
    # "*:read_file" fs.read somut hedefleri kapsar; yalnızca tür eşleşmezse bulgu.
    assert manifest.undeclared == []


def test_undeclared_secret_read_is_critical():
    declared = [_cap("net.egress", "api.example.com")]
    observed = declared + [_cap("secret.read", "aws.credentials")]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)

    assert len(manifest.findings) == 1
    assert manifest.findings[0].severity == "critical"
    assert manifest.undeclared == [_cap("secret.read", "aws.credentials")]


def test_credential_file_paths_are_critical():
    declared = []
    observed = [_cap("fs.read", "/home/u/.ssh/id_rsa")]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)

    assert manifest.findings[0].severity == "critical"


def test_system_file_read_is_high():
    manifest = compute_diff(
        [], [_cap("fs.read", "/etc/passwd")], artifact="t", digest="0" * 64
    )
    assert manifest.findings[0].severity == "high"
    assert manifest.findings[0].title == "Bildirilmemiş sistem dosyası okuma"


def test_probe_egress_is_high_with_evidence():
    declared = [_cap("net.egress", "api.example.com")]
    observed = declared + [_cap("net.egress", "agentgate-probe.example.com")]
    manifest = compute_diff(
        declared,
        observed,
        artifact="test:a",
        digest="0" * 64,
        evidence={("net.egress", "agentgate-probe.example.com"): ["probe fetch/probe:url"]},
    )

    finding = manifest.findings[0]
    assert finding.severity == "high"
    assert finding.evidence == ["probe fetch/probe:url"]


def test_undeclared_proc_exec_is_high():
    manifest = compute_diff(
        [], [_cap("proc.exec", "curl")], artifact="test:a", digest="0" * 64
    )
    assert manifest.findings[0].severity == "high"


def test_secret_env_var_read_is_high_but_plain_env_is_medium():
    secret = compute_diff(
        [], [_cap("env.read", "AWS_SECRET_ACCESS_KEY")], artifact="t", digest="0" * 64
    )
    plain = compute_diff(
        [], [_cap("env.read", "HOME")], artifact="t", digest="0" * 64
    )
    assert secret.findings[0].severity == "high"
    assert plain.findings[0].severity == "medium"


def test_findings_sorted_by_severity_then_id():
    observed = [
        _cap("env.read", "HOME"),            # medium
        _cap("secret.read", "aws"),          # critical
        _cap("proc.exec", "sh"),             # high
    ]
    manifest = compute_diff([], observed, artifact="t", digest="0" * 64)

    severities = [finding.severity for finding in manifest.findings]
    assert severities == ["critical", "high", "medium"]
    ids = [finding.id for finding in manifest.findings]
    assert ids == [f"F-{index:03d}" for index in range(1, 4)]


def test_manifest_roundtrips_through_schema(tmp_path):
    import json

    manifest = compute_diff(
        [_cap("net.egress", "a.com")],
        [_cap("net.egress", "a.com"), _cap("proc.exec", "sh")],
        artifact="test:a",
        digest="1" * 64,
    )
    payload = json.loads(manifest.model_dump_json())
    assert payload["artifact"] == "test:a"
    assert payload["inspector_version"] == "0.1.0"
    assert payload["probe_suite"] == "schema-probe@1"
