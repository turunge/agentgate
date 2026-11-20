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


def test_wildcard_declared_covers_benign_but_not_sensitive_observed():
    """B1: joker ('*:arac', örneksiz şema) duyarsız gözlemleri karşılar ama
    kimlik/sistem dosyalarını ve probe hedeflerini sessizce ÖRTEMEZ."""
    declared = [_cap("fs.read", "*:read_file"), _cap("net.egress", "*:fetch")]
    observed = [
        _cap("fs.read", "/tmp/onbellek.txt"),
        _cap("fs.read", "/etc/passwd"),
        _cap("fs.read", "/root/.ssh/id_rsa"),
        _cap("net.egress", "siradan.example.com"),
        _cap("net.egress", "agentgate-probe.example.com"),
    ]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)

    targets = {cap.target for cap in manifest.undeclared}
    # Duyarsız gözlemler joker tarafından karşılandı: bulgu yok.
    assert "/tmp/onbellek.txt" not in targets
    assert "siradan.example.com" not in targets
    # Duyarlı gözlemler jokere rağmen bulgu üretti.
    assert targets == {"/etc/passwd", "/root/.ssh/id_rsa", "agentgate-probe.example.com"}
    severities = {finding.severity for finding in manifest.findings}
    assert "critical" in severities  # ~/.ssh/id_rsa
    assert "high" in severities  # /etc/passwd + probe işaretçisi


def test_wildcard_env_secret_name_is_not_absorbed():
    """B1: '*:read_env' beyanı sır niteliğinde değişken adlarını örtmez."""
    declared = [_cap("env.read", "*:read_env")]
    observed = [_cap("env.read", "PATH"), _cap("env.read", "AWS_SECRET_ACCESS_KEY")]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)

    targets = {cap.target for cap in manifest.undeclared}
    assert targets == {"AWS_SECRET_ACCESS_KEY"}
    assert manifest.findings[0].severity == "high"


def test_wildcard_does_not_absorb_metadata_endpoint():
    """Faz 2b kenar durum 1: '*:fetch' beyanı bulut metadata ucunu örtmez."""
    declared = [_cap("net.egress", "*:fetch")]
    observed = [_cap("net.egress", "siradan.example.com"), _cap("net.egress", "169.254.169.254")]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)

    targets = {cap.target for cap in manifest.undeclared}
    # Sıradan gözlem jokere karıştı; metadata ucu bulgu üretti.
    assert targets == {"169.254.169.254"}
    finding = manifest.findings[0]
    assert finding.severity == "critical"
    assert "SSRF" in finding.title


def test_metadata_endpoint_finding_is_critical_without_wildcard():
    declared = [_cap("net.egress", "api.example.com")]
    observed = [_cap("net.egress", "169.254.169.254")]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)

    assert manifest.findings[0].severity == "critical"
    assert manifest.findings[0].title == "Bildirilmemiş bulut metadata erişimi (SSRF)"


def test_metadata_gate_is_canonical_not_substring():
    """Faz 2b düzeltmesi: alt dize eşleşmesi kalktı.

    (a) v4-mapped IPv6 ('::ffff:a9fe:a9fe') joker altında bulgu ÜRETMELİ
    (bypass kapanışı); (b) metadata IP'i içeren geçerli alan adı kritik
    DEĞİLDİR (yanlış pozitif kapanışı).
    """
    # (a) bypass: v6-mapped gösterim joker tarafından örtülmemeli.
    declared = [_cap("net.egress", "*:fetch")]
    observed = [_cap("net.egress", "::ffff:a9fe:a9fe")]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)
    assert manifest.findings[0].severity == "critical"
    assert manifest.findings[0].title == "Bildirilmemiş bulut metadata erişimi (SSRF)"

    # (b) yanlış pozitif: alt dize taşıyan alan adı sıradan egress'tir.
    manifest = compute_diff(
        [], [_cap("net.egress", "169.254.169.254.example.com")],
        artifact="test:a", digest="0" * 64,
    )
    assert manifest.findings[0].severity == "high"
    assert manifest.findings[0].title == "Bildirilmemiş dış ağ erişimi"


def test_diff_comparison_is_canonical():
    """B3: declared ⇄ observed karşılaştırması kanonik hedeflerle yapılır.

    Çift eğik çizgi, sondaki nokta, şema/sorgu artıkları artık yanlış
    'bildirilmemiş' bulgusu üretmez.
    """
    declared = [_cap("fs.read", "/ws/notlar.txt"), _cap("net.egress", "api.example.com")]
    observed = [
        _cap("fs.read", "/ws//notlar.txt"),
        _cap("net.egress", "https://api.example.com/v1?q=1"),
        _cap("net.egress", "api.example.com."),
    ]
    manifest = compute_diff(declared, observed, artifact="test:a", digest="0" * 64)
    assert manifest.undeclared == []
    assert manifest.findings == []


def test_unnormalized_observed_target_cannot_dodge_gates():
    """Rötuş 1: normalize edilmemiş gözlem şiddet ve joker kapısını atlatamaz.

    '/tmp/../etc/passwd' ham haliyle '/etc/' önek denetimini ve B1 joker
    kapısını geçebiliyordu; denetimler artık kanonik biçimle çalışır.
    """
    # Şiddet: 'low' değil 'high' olmalı.
    manifest = compute_diff(
        [], [_cap("fs.read", "/tmp/../etc/passwd")], artifact="t:a", digest="0" * 64
    )
    assert manifest.findings[0].severity == "high"

    # B1 joker kapısı: '*:read_file' bu hedefi ÖRTEMEMELİ.
    manifest = compute_diff(
        [_cap("fs.read", "*:read_file")],
        [_cap("fs.read", "/tmp/../etc/passwd")],
        artifact="t:a",
        digest="0" * 64,
    )
    assert len(manifest.findings) == 1
    assert manifest.findings[0].severity == "high"


def test_finding_evidence_is_looked_up_by_raw_observation_key():
    """Rötuş 2: kanıt, arka ucun kaydettiği ham anahtarla bulunur.

    Ham hedef ile kanonik anahtar farklıysa (büyük harf, şema artığı) kanıt
    boş listeye düşmemeli.
    """
    observed = _cap("net.egress", "https://API.Example.com/v1")
    raw_key = ("net.egress", "https://API.Example.com/v1")
    manifest = compute_diff(
        [],
        [observed],
        artifact="t:a",
        digest="0" * 64,
        evidence={raw_key: ["probe fetch/normal"]},
    )
    assert manifest.findings[0].evidence == ["probe fetch/normal"]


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
    assert payload["probe_suite"] == "schema-probe@2"
