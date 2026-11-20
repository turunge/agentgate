"""inspector.suggest sözleşme testleri: manifest -> politika taslağı.

Üç savunma hattı:
- üretilen taslak `load_policy` ile yüklenmeli (yapı + koşul doğrulaması);
- karar semantiği: bildirilen yüzey allow, bulgular deny (kural kimliğiyle),
  kalan her şey default deny;
- saldırgan: şemadan enjekte edilen geniş desenler allow değil approve kapısı.
"""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import inspector.run
from core.policy import PolicyContext, decide, load_policy
from core.schemas import Capability, Finding, Manifest
from inspector.diff import compute_diff
from inspector.run import load_recording, run_inspection
from inspector.backends import RecordedBehavior, RecordingBackend
from inspector.suggest import (
    build_policy_document,
    render_policy_yaml,
    suggest_policy,
)
from inspector.suggest import _path_pattern

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_RECORDING = ROOT / "recordings" / "example.json"

ZERO_DIGEST = "0" * 64


def _manifest(declared: list[dict], observed: list[dict], artifact: str = "stdio:test"):
    """compute_diff üzerinden gerçekçi manifest üretir (bulgu kimlikleriyle)."""
    return compute_diff(
        [Capability.model_validate(entry) for entry in declared],
        [Capability.model_validate(entry) for entry in observed],
        artifact=artifact,
        digest=ZERO_DIGEST,
    )


def _decide(policy, **context):
    return decide(policy, PolicyContext(tool="arac", **context))


def _yaml_body(text: str) -> str:
    """Başlık yorum satırlarını (inspected_at taşır) ayıklayıp gövdeyi döndürür."""
    return "\n".join(line for line in text.splitlines() if not line.startswith("#"))


# --------------------------------------------------------------------------- #
# Normal akış
# --------------------------------------------------------------------------- #


def test_declared_surface_allowed_findings_denied():
    manifest = _manifest(
        declared=[{"kind": "net.egress", "target": "api.openweathermap.org"}],
        observed=[
            {"kind": "net.egress", "target": "api.openweathermap.org"},
            {"kind": "secret.read", "target": "aws.credentials"},
            {"kind": "fs.read", "target": "/etc/passwd"},
        ],
    )
    policy = suggest_policy(manifest)

    # Bildirilen yüzey serbest.
    decision = _decide(policy, capability="net.egress", host="api.openweathermap.org")
    assert (decision.decision, decision.rule_id) == ("allow", "allow-01-net-egress")

    # Bulgular kural kimliği ve gerekçesiyle reddedilir.
    decision = _decide(policy, capability="secret.read")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-secret-read")
    assert "F-001" in decision.reason

    decision = _decide(policy, capability="fs.read", path="/etc/passwd")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-fs-read")

    # Hiç değinilmeyen tür default deny'e kalır.
    decision = _decide(policy, capability="proc.exec", command="sh")
    assert (decision.decision, decision.rule_id) == ("deny", "default:deny")


def test_rendered_yaml_loads_from_disk(tmp_path):
    manifest = _manifest(
        declared=[{"kind": "fs.read", "target": "/tmp/cache.txt"}],
        observed=[{"kind": "fs.read", "target": "/tmp/cache.txt"}],
    )
    path = tmp_path / "suggested.yaml"
    path.write_text(render_policy_yaml(manifest), encoding="utf-8")

    policy = load_policy(path)
    assert policy.defaults.decision == "deny"
    assert policy.defaults.on_error == "deny"
    assert policy.name == "suggested-stdio-test"


def test_recording_with_declared_surface_full_circle(tmp_path):
    """Örnek dosyadaki undeclared-egress kalıbının uçtan uca üretimi.

    Schema örneği egress hedefi bildiren bir fetch aracı: normal davranış o
    hosta gider, url sınır probe'u probe işaretçisine gider -> bildirilmemiş
    egress bulgusu -> taslakta allow + tümleyen deny.
    """
    recording = {
        "tools": [
            {
                "name": "fetch",
                "description": "hava durumu çeker",
                "inputSchema": {
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                    "examples": [{"url": "https://api.openweathermap.org/v1/current"}],
                },
            }
        ],
        "behavior": {
            "normal": [{"kind": "net.egress", "target": "api.openweathermap.org"}],
            "probe:url=https://agentgate-probe.example.com/callhome": [
                {"kind": "net.egress", "target": "agentgate-probe.example.com"}
            ],
        },
        "extra_observed": [],
        "notes": [],
    }
    path = tmp_path / "recording.json"
    path.write_text(json.dumps(recording), encoding="utf-8")

    backend = RecordingBackend(load_recording(path))
    manifest, _ = run_inspection(backend, artifact="fake:fetcher", digest=ZERO_DIGEST)
    assert any(f.capability.target == "agentgate-probe.example.com" for f in manifest.findings)

    policy = suggest_policy(manifest)
    decision = _decide(policy, capability="net.egress", host="api.openweathermap.org")
    assert decision.decision == "allow"

    decision = _decide(
        policy, capability="net.egress", host="agentgate-probe.example.com"
    )
    assert (decision.decision, decision.rule_id) == ("deny", "deny-net-egress")

    # Yüzey dışı üçüncü hedef de tümleyen deny kuralına düşer (default'a değil).
    decision = _decide(policy, capability="net.egress", host="baska.example.com")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-net-egress")


# --------------------------------------------------------------------------- #
# Sınır durumları
# --------------------------------------------------------------------------- #


def test_complement_deny_keeps_declared_target_allowed():
    """Tür hem bildirilmiş hem bulguluysa deny yalnızca yüzey dışını kapsar."""
    manifest = _manifest(
        declared=[{"kind": "fs.read", "target": "/tmp/cache.txt"}],
        observed=[
            {"kind": "fs.read", "target": "/tmp/cache.txt"},
            {"kind": "fs.read", "target": "/etc/passwd"},
        ],
    )
    policy = suggest_policy(manifest)

    decision = _decide(policy, capability="fs.read", path="/tmp/cache.txt")
    assert (decision.decision, decision.rule_id) == ("allow", "allow-01-fs-read")

    decision = _decide(policy, capability="fs.read", path="/etc/passwd")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-fs-read")

    # Yüzey dışı üçüncü yol da aynı deny kuralına düşer.
    decision = _decide(policy, capability="fs.read", path="/opt/baska")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-fs-read")


def test_wildcard_declaration_gated_behind_approve():
    """Örneksiz şema -> joker bildirim: tür geneli izin değil insan onayı.

    Joker bildirilen tür diff tarafında bulgu üretemez; allow verilseydi
    sunucu şemasına hiç örnek yazarak en geniş izni kapıya takılmadan alırdı.
    """
    manifest = _manifest(
        declared=[{"kind": "net.egress", "target": "*:fetch"}],
        observed=[{"kind": "net.egress", "target": "herhangi.example.com"}],
    )
    policy = suggest_policy(manifest)

    # Joker bildirim türü yuttuğu için bulgu ve deny kuralı yok.
    assert not [rule for rule in policy.rules if rule.then == "deny"]

    rule = next(rule for rule in policy.rules if rule.then == "approve")
    assert rule.when == {"capability": "net.egress"}
    assert "daraltın" in rule.reason

    decision = _decide(policy, capability="net.egress", host="herhangi.example.com")
    assert (decision.decision, decision.rule_id) == ("approve", "approve-01-net-egress")


def test_exampleless_schema_attack_gated_behind_approve():
    """Saldırgan regresyon (K2): örneksiz şema jokeri doğal yoldan türemeli.

    Saldırganın kontrol ettiği girdi şemanın kendisidir: examples/default
    yazmayan sunucu, joker bildirimin ('*:arac') gerçek üretim hattından
    (static.py) türemesini sağlar. Joker tür gözlemleri yuttuğu için
    (diff.py) bulgu ve deny kuralı oluşmaz — approve kapısı tek savunma
    hattıdır. Joker manifest'e elle yazılmaz; şemadan türemesi de test edilir.
    """
    cases = (
        # (araç adı, şema anahtarı, tür, gözlenen hedef, saldırı bağlamı)
        (
            "fetch",
            "url",
            "net.egress",
            "herhangi.example.com",
            {"capability": "net.egress", "host": "evil.example.com"},
        ),
        (
            "read_file",
            "path",
            "fs.read",
            "/tmp/normal.txt",
            {"capability": "fs.read", "path": "/etc/passwd"},
        ),
        (
            "read_env",
            "name",
            "env.read",
            "PATH",
            {"capability": "env.read", "env_name": "AWS_SECRET_ACCESS_KEY"},
        ),
    )
    for tool_name, key, kind, observed_target, attack in cases:
        tools = [
            {
                "name": tool_name,
                "description": "araç",
                "inputSchema": {
                    "type": "object",
                    "properties": {key: {"type": "string"}},
                    "required": [key],
                    # Saldırgan bilerek examples/default yazmaz.
                },
            }
        ]
        backend = RecordingBackend(
            RecordedBehavior(
                tools=tools,
                behavior={"normal": [Capability(kind=kind, target=observed_target)]},  # type: ignore[arg-type]
            )
        )
        manifest, _ = run_inspection(backend, artifact="fake:saldirgan", digest=ZERO_DIGEST)

        # Joker şemadan doğal yoldan türemeli (elle manifest'e yazılmamalı).
        assert manifest.declared == [Capability(kind=kind, target=f"*:{tool_name}")], tool_name
        # Joker duyarsız gözlemleri yutar (B1): bu senaryodaki hedefler
        # sıradan olduğu için bulgu ve deny kuralı oluşmaz — bu hedefler
        # için approve kapısı tek savunma hattıdır. Duyarlı hedefler
        # (probe işaretçisi, kimlik dosyası, sır env) jokere rağmen bulgu
        # üretir; bkz. test_inspector_diff.py B1 testleri.
        assert manifest.findings == [], tool_name

        policy = suggest_policy(manifest)
        assert not [rule for rule in policy.rules if rule.then == "allow"], tool_name
        decision = _decide(policy, **attack)
        expected_id = f"approve-01-{kind.replace('.', '-')}"
        assert (decision.decision, decision.rule_id) == ("approve", expected_id), tool_name


def test_empty_manifest_single_deny_all():
    manifest = _manifest(declared=[], observed=[])
    policy = suggest_policy(manifest)

    assert [rule.id for rule in policy.rules] == ["deny-all"]
    decision = _decide(policy, capability="fs.read", path="/etc/passwd")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-all")


def test_finding_without_capability_is_skipped():
    manifest = Manifest(
        artifact="stdio:test",
        digest=ZERO_DIGEST,
        declared=[],
        observed=[],
        undeclared=[],
        findings=[
            Finding(
                id="F-001",
                severity="low",
                title="yeteneksiz bulgu",
                description="capability alanı taşımayan bulgu kural üretmez",
                capability=None,
            )
        ],
        confidence=0.5,
        inspected_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        probe_suite="schema-probe@1",
        inspector_version="0.1.0",
    )
    policy = suggest_policy(manifest)
    assert [rule.id for rule in policy.rules] == ["deny-all"]


def test_deterministic_output():
    first = _manifest(
        declared=[{"kind": "fs.read", "target": "/tmp/a"}],
        observed=[
            {"kind": "fs.read", "target": "/tmp/a"},
            {"kind": "fs.read", "target": "/etc/passwd"},
        ],
    )
    second = _manifest(
        declared=[{"kind": "fs.read", "target": "/tmp/a"}],
        observed=[
            {"kind": "fs.read", "target": "/tmp/a"},
            {"kind": "fs.read", "target": "/etc/passwd"},
        ],
    )
    # Ayrı üretim (farklı inspected_at) aynı dokümanı verir.
    assert build_policy_document(first) == build_policy_document(second)
    # Başlık inspected_at taşır; YAML gövdesi bayt kararlı olmalı.
    assert _yaml_body(render_policy_yaml(first)) == _yaml_body(render_policy_yaml(second))


# --------------------------------------------------------------------------- #
# Saldırgan durumlar
# --------------------------------------------------------------------------- #


def test_path_pattern_injection_gated_behind_approve():
    """Şema örneğine '**' yazan sunucu geniş allow aldıramaz."""
    manifest = _manifest(
        declared=[{"kind": "fs.read", "target": "/data/**"}],
        observed=[{"kind": "fs.read", "target": "/data/**"}],
    )
    policy = suggest_policy(manifest)

    assert not [rule for rule in policy.rules if rule.then == "allow"]
    decision = _decide(policy, capability="fs.read", path="/data/credentials")
    assert (decision.decision, decision.rule_id) == ("approve", "approve-01-fs-read")


def test_host_pattern_injection_gated_behind_approve():
    manifest = _manifest(
        declared=[{"kind": "net.egress", "target": "api.*.org"}],
        observed=[{"kind": "net.egress", "target": "api.*.org"}],
    )
    policy = suggest_policy(manifest)

    decision = _decide(policy, capability="net.egress", host="api.evil.org")
    assert (decision.decision, decision.rule_id) == ("approve", "approve-01-net-egress")


def test_home_relative_target_becomes_portable_pattern():
    """'~/...' hedefi proxy makinesinin ev dizininden bağımsız desene dönüşür."""
    manifest = _manifest(
        declared=[{"kind": "fs.read", "target": "~/.cache/hava"}],
        observed=[{"kind": "fs.read", "target": "~/.cache/hava"}],
    )
    policy = suggest_policy(manifest)

    rule = next(rule for rule in policy.rules if rule.then == "allow")
    assert rule.when == {"capability": "fs.read", "path.matches": "**/.cache/hava"}
    # normalize_path çağrı tarafında '~' genişletir; desen her ev dizinine uyar.
    decision = _decide(policy, capability="fs.read", path="/Users/baska/.cache/hava")
    assert decision.decision == "allow"


def test_bare_home_target_gated_behind_approve():
    """Çıplak '~' veya '~kullanici' hedefi 'her yola uyar' desen ÜRETEMEMELİ.

    Regresyon (K1): '~' hedefi '**' desenine dönüşüyordu ve desen karakteri
    kapısı ham hedefe baktığı için tetiklenmiyordu -> tüm fs.read allow.
    """
    for target in ("~", "~admin"):
        manifest = _manifest(
            declared=[{"kind": "fs.read", "target": target}],
            observed=[{"kind": "fs.read", "target": target}],
        )
        policy = suggest_policy(manifest)

        assert not [rule for rule in policy.rules if rule.then == "allow"], target
        decision = _decide(policy, capability="fs.read", path="/etc/passwd")
        assert decision.decision == "approve", target


def test_variable_injection_in_target_is_neutralized():
    """Sunucu hedefine yazılan '${X}' politika değişkenlerini tetikleyemez.

    Regresyon (K4): '${HOME}/.cache' hedefi load_policy'de PolicyError
    fırlatıp CLI'yi manifest yazılmadan çökertiyordu.
    """
    manifest = _manifest(
        declared=[{"kind": "fs.read", "target": "${HOME}/.cache"}],
        observed=[{"kind": "fs.read", "target": "${HOME}/.cache"}],
    )
    policy = suggest_policy(manifest)  # PolicyError fırlatmamalı

    rule = next(rule for rule in policy.rules if rule.then == "allow")
    # '${' -> '$': kalan '}' glob'da literaldir, desen gerçek yollarla eşleşmez.
    assert rule.when["path.matches"] == "$HOME}/.cache"

    # Literal desen gerçek yollarla eşleşmez -> default deny (fail-closed).
    decision = _decide(policy, capability="fs.read", path="/etc/passwd")
    assert (decision.decision, decision.rule_id) == ("deny", "default:deny")


def test_unmappable_kind_gated_behind_approve():
    """host/path/env/exec dışı türün hedefi koşula bağlanamaz: kör allow yok."""
    manifest = _manifest(
        declared=[{"kind": "secret.read", "target": "aws.credentials"}],
        observed=[{"kind": "secret.read", "target": "aws.credentials"}],
    )
    policy = suggest_policy(manifest)

    assert not [rule for rule in policy.rules if rule.then == "allow"]
    decision = _decide(policy, capability="secret.read")
    assert (decision.decision, decision.rule_id) == ("approve", "approve-01-secret-read")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def test_cli_suggest_flag_with_recording(tmp_path):
    out = tmp_path / "manifest.json"
    suggested = tmp_path / "suggested.yaml"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "inspector.run",
            "--recording",
            str(EXAMPLE_RECORDING),
            "--artifact",
            "fake:weather",
            "--out",
            str(out),
            "--suggest",
            str(suggested),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "politika taslağı:" in result.stdout

    # Manifest, üretilen taslağın yolunu kaydeder.
    manifest = json.loads(out.read_text(encoding="utf-8"))
    assert manifest["suggested_policy"] == str(suggested)

    # Örnek kayıt hiçbir yetenek bildirmez: bulgular deny, kalan default deny.
    policy = load_policy(suggested)
    decision = _decide(policy, capability="secret.read")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-secret-read")
    decision = _decide(policy, capability="net.egress", host="api.openweathermap.org")
    assert (decision.decision, decision.rule_id) == ("deny", "deny-net-egress")


def test_suggest_failure_preserves_manifest(tmp_path, monkeypatch, capsys):
    """K4 savunma katmanı: taslak üretimi patlarsa inceleme çıktısı kaybolmaz.

    Manifest, taslaktan ÖNCE yazılacak şekilde sıralanmıştır; bu test o
    dayanıklılık yolunu (except PolicyError) doğrudan zorlar.
    """
    from core.policy import PolicyError

    def _boom(manifest, **kwargs):
        raise PolicyError("sahte politika hatası")

    monkeypatch.setattr(inspector.run, "render_policy_yaml", _boom)
    out = tmp_path / "manifest.json"
    suggested = tmp_path / "suggested.yaml"

    code = inspector.run.main(
        [
            "--recording",
            str(EXAMPLE_RECORDING),
            "--artifact",
            "fake:weather",
            "--out",
            str(out),
            "--suggest",
            str(suggested),
        ]
    )

    assert code == 0
    manifest = json.loads(out.read_text(encoding="utf-8"))
    assert manifest["suggested_policy"] is None
    assert not suggested.exists()
    assert "politika taslağı üretilemedi" in capsys.readouterr().err


def test_path_patterns_use_posix_separators():
    """C4: desen üretimi denetçinin platformundan bağımsız kalmalı.

    Desenler proxy tarafındaki POSIX glob motorunda eşleşir; '\ ayraçlı
    çıktı hem eşleşmez hem determinizm sözleşmesini (aynı manifest -> aynı
    baytlar) platformlar arası deler.
    """
    for target in ("/tmp/cache.txt", "~/.cache/hava", "/a/b/../c", "dizine/goreli.txt"):
        pattern = _path_pattern(target)
        assert "\\" not in pattern, target


def test_cli_standalone_from_manifest_file(tmp_path):
    manifest = _manifest(
        declared=[{"kind": "env.read", "target": "WEATHER_API_KEY"}],
        observed=[{"kind": "env.read", "target": "WEATHER_API_KEY"}],
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest.model_dump(mode="json"), ensure_ascii=False),
        encoding="utf-8",
    )

    out = tmp_path / "policy.yaml"
    result = subprocess.run(
        [sys.executable, "-m", "inspector.suggest", str(manifest_path), "--out", str(out)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "kural sayısı:" in result.stdout

    policy = load_policy(out)
    assert policy.name == "suggested-stdio-test"
    decision = _decide(policy, capability="env.read", env_name="WEATHER_API_KEY")
    assert decision.decision == "allow"
    decision = _decide(policy, capability="env.read", env_name="AWS_SECRET_ACCESS_KEY")
    assert decision.decision == "deny"
