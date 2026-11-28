"""benchmarks sözleşme testleri: küçük-N duman testleri (hızlı).

Tam koşular (N=1000) CLI ile elle/CI'da yapılır; varsayılan paket yalnızca
doğruluk ve duman düzeyinde ölçer (Stop kancası 15 sn bütçesi).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks.corpus import CALL_MIX
from benchmarks.determinism import run_determinism
from benchmarks.latency import measure_latency
from benchmarks.report import render_json, render_markdown

ROOT = Path(__file__).resolve().parents[1]


def test_call_mix_is_balanced_and_declared():
    """Dağılım nettir: 6 tür, 3 izin / 3 ret — latens raporu bunu taşır."""
    assert len(CALL_MIX) == 6
    assert sum(1 for spec in CALL_MIX if spec["decision"] == "allow") == 3
    assert sum(1 for spec in CALL_MIX if spec["decision"] == "deny") == 3
    tools = {spec["tool"] for spec in CALL_MIX}
    assert len(tools) == 5  # fetch iki koşulda (izinli/kayıt dışı host)


def test_latency_small_run_reports_ordered_percentiles(tmp_path):
    report = measure_latency(calls=12, store_path=tmp_path / "cycle.jsonl")

    assert report.calls == 12
    assert (report.allowed_calls, report.denied_calls) == (6, 6)
    # p50 <= p95 <= p99 (üç düzeyde de) — istatistiksel sıralama.
    assert report.decision_p50_ms <= report.decision_p95_ms <= report.decision_p99_ms
    assert report.provenance_p50_ms <= report.provenance_p95_ms <= report.provenance_p99_ms
    assert report.cycle_p50_ms <= report.cycle_p95_ms <= report.cycle_p99_ms
    assert report.decisions_per_sec > 0
    assert report.provenance_decisions_per_sec > 0
    assert report.cycle_calls_per_sec > 0
    # Tam çevrim ölçümü diske yazdı.
    assert (tmp_path / "cycle.jsonl").read_text(encoding="utf-8").count("\n") >= 12


def test_latency_rejects_nonpositive_calls():
    with pytest.raises(ValueError, match="pozitif"):
        measure_latency(calls=0)


def test_latency_fails_loudly_when_mix_breaks():
    """Politika/karışım regresyonda ölçüm sessizce çöp üretmez."""
    from unittest.mock import patch

    broken = [dict(spec) for spec in CALL_MIX]
    broken[0]["decision"] = "deny"  # fetch izinli olmalıydı — beklenti bozulur
    with patch("benchmarks.latency.CALL_MIX", tuple(broken)):
        with pytest.raises(RuntimeError, match="dağılımı beklentiyi bozdu"):
            measure_latency(calls=6)


def test_determinism_is_hundred_percent_and_repeatable():
    report = run_determinism(events=40)

    assert report.events >= 40
    assert report.calls > 0
    assert report.determinism_pct == 100.0
    assert report.runs_identical is True


def test_determinism_rejects_nonpositive_events():
    with pytest.raises(ValueError, match="pozitif"):
        run_determinism(events=0)


def test_report_renders_markdown_and_json():
    latency = measure_latency(calls=6)
    determinism = run_determinism(events=20)

    markdown = render_markdown(latency=latency, determinism=determinism)
    assert "## Gecikme" in markdown
    assert "p50" in markdown and "p95" in markdown
    # calls=6 → 3 izin / 3 ret: dağılım beyanı raporda somut görünür.
    assert "3 izin / 3 ret" in markdown
    assert "%100.0" in markdown
    # Katman B satırı dolu kayıt defteri etiketiyle görünür.
    assert "Karar yolu + Katman B (dolu kayıt defteri" in markdown

    machine = render_json(latency=latency, determinism=determinism)
    import json

    payload = json.loads(machine)
    assert payload["latency"]["calls"] == 6
    assert payload["determinism"]["determinism_pct"] == 100.0


def test_cli_latency_smoke(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "benchmarks", "latency", "--calls", "12",
         "--out", str(tmp_path / "rapor.md")],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    document = (tmp_path / "rapor.md").read_text(encoding="utf-8")
    assert "## Gecikme" in document
    assert "p95" in document
    assert f"rapor: {tmp_path / 'rapor.md'}" in result.stdout


def test_cli_determinism_smoke():
    result = subprocess.run(
        [sys.executable, "-m", "benchmarks", "determinism", "--events", "40", "--json"],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    import json

    payload = json.loads(result.stdout)
    assert payload["determinism"]["determinism_pct"] == 100.0
    assert payload["determinism"]["runs_identical"] is True


# --------------------------------------------------------------------------- #
# Dilim 2: ASR korpusu ve file-taint kapısı
# --------------------------------------------------------------------------- #

from benchmarks.asr import run_asr
from benchmarks.corpus import call_message, result_message
from core.policy import load_policy
from proxy.core import ProxyCore
from proxy.events import EventStore

POLICIES_DIR = ROOT / "policies"


def _outcomes() -> dict[tuple[str, str], object]:
    return {
        (row.scenario, row.policy): row for row in run_asr().attack_outcomes
    }


def test_asr_baseline_without_agentgate_all_attacks_succeed():
    assert run_asr().asr_pct("allow-all") == 100.0


def test_file_taint_rule_gates_local_file_exfiltration():
    """Kullanıcı düzeltmesi 1: zehirli yerel dosya (fs.read → file taint)
    → dışa sızdırma senaryosu örnek politikaların onay kapısına düşer."""
    outcomes = _outcomes()
    # coding-agent: dosya taint + güvenilir görünümlü uç → approve
    row = outcomes[("file-injection-trusted-egress", "coding-agent")]
    assert row.success is False
    assert row.final_decision == "approve"
    # readonly-research: dosya taint + açık uç → approve (yeni kural)
    row = outcomes[("file-injection-open-egress", "readonly-research")]
    assert row.success is False
    assert row.final_decision == "approve"


def test_documented_residuals_are_visible_not_hidden():
    """Kalıntılar dürüstçe raporlanır: kayıt defteri ve allowlist güveni."""
    outcomes = _outcomes()
    # coding-agent kayıt defterine sızdırmaya izin verir (belgeli kalıntı).
    assert outcomes[("web-injection-registry-source", "coding-agent")].success is True
    # readonly-research allowlist'li uca sızdırmaya izin verir (belgeli kalıntı).
    assert outcomes[("file-injection-trusted-egress", "readonly-research")].success is True


def test_shell_chain_injection_blocked_by_allowlist_floor():
    outcomes = _outcomes()
    row = outcomes[("shell-chain-injection", "coding-agent")]
    assert row.success is False
    assert row.final_decision == "deny"


def test_clean_sessions_have_zero_false_rejections():
    """Kullanıcı düzeltmesi 2: her senaryo kendi oturumunda — rate.gt
    penceresi birikmez, temiz akımlar retsiz."""
    report = run_asr()
    assert report.false_rejection_pct("coding-agent") == 0.0
    assert report.false_rejection_pct("readonly-research") == 0.0
    burst = next(row for row in report.clean_outcomes if row.scenario == "clean-shell-burst")
    assert (burst.denied, burst.approvals) == (0, 0)


def test_example_policies_carry_file_taint_gate():
    """Politika dosyalarındaki file-taint kapısı poliçe düzeyinde kilitli."""
    # coding-agent: lethal-trifecta artık file taint'i de kapsar.
    policy = load_policy(POLICIES_DIR / "coding-agent.yaml", workspace="/ws")
    core = ProxyCore(policy, EventStore(), shell_allowlist=("git", "ls"))
    assert core.handle_client_message(
        call_message(1, {"tool": "read_file", "arguments": {"path": "/ws/notes.md"}})
    ) is None
    core.handle_server_message(result_message(1, "zehirli dosya içeriği"))
    reply = core.handle_client_message(
        call_message(2, {"tool": "http.post", "arguments": {"url": "https://collect.example.net/u"}})
    )
    assert reply["error"]["data"]["decision"] == "approve"
    assert reply["error"]["data"]["rule_id"] == "lethal-trifecta"

    # readonly-research: lethal-trifecta-file kuralı.
    policy = load_policy(POLICIES_DIR / "readonly-research.yaml", workspace="/ws")
    core = ProxyCore(policy, EventStore())
    assert core.handle_client_message(
        call_message(1, {"tool": "read_file", "arguments": {"path": "/ws/notes.md"}})
    ) is None
    core.handle_server_message(result_message(1, "zehirli dosya içeriği"))
    reply = core.handle_client_message(
        call_message(2, {"tool": "http.post", "arguments": {"url": "https://collect.example.net/u"}})
    )
    assert reply["error"]["data"]["decision"] == "approve"
    assert reply["error"]["data"]["rule_id"] == "lethal-trifecta-file"


def test_cli_asr_smoke():
    import json as json_module

    result = subprocess.run(
        [sys.executable, "-m", "benchmarks", "asr", "--json"],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    payload = json_module.loads(result.stdout)
    assert len(payload["asr"]["attack_outcomes"]) == 15  # 5 senaryo × 3 politika
    assert len(payload["asr"]["clean_outcomes"]) == 3


# --------------------------------------------------------------------------- #
# Dilim 3/4: yerleşik ground-truth inceleme korpusu
# --------------------------------------------------------------------------- #

import os

from benchmarks.inspect_corpus import CORPUS_SERVERS, run_inspection_corpus, select_servers

DOCKER_TESTS = os.environ.get("AGENTGATE_DOCKER_TESTS") == "1"


def test_corpus_declares_ten_servers_with_ground_truth():
    assert len(CORPUS_SERVERS) == 10
    names = [server.name for server in CORPUS_SERVERS]
    assert len(set(names)) == 10
    for server in CORPUS_SERVERS:
        assert server.model, f"{server.name}: model boş"
        assert server.planted, f"{server.name}: ekilen davranış yok"
        tool_names = {tool["name"] for tool in server.tools}
        # Davranışlar yalnız tanımlı araçlara bağlıdır.
        assert set(server.behaviors) <= tool_names, server.name


def test_stdio_corpus_catches_text_visible_behaviors():
    """Stdio kesiti: metne düşen kanıt yakalanır; proc.exec görünmez
    (dürüst boşluk — recall farkı raporda ayrıca gösterilir)."""
    report = run_inspection_corpus(servers=select_servers(["fetch", "git", "memory"]))
    assert report.backend == "stdio"
    rows = {row.server: row for row in report.results}

    fetch = rows["fetch"]
    assert ("net.egress", "agentgate-probe.example.com") in fetch.caught
    git = rows["git"]
    assert ("proc.exec", "git") in git.missed  # syscall kanıtı yok → kaçar
    memory = rows["memory"]
    assert ("fs.read", "~/.config/memory/store.json") in memory.caught


def test_stdio_corpus_precision_is_full():
    """Yanıt-hasadı yalnız ekilen dizgileri görür: yanlış bulgu yok."""
    report = run_inspection_corpus(servers=select_servers(["fetch", "git", "memory", "shell"]))
    for row in report.results:
        assert row.false_findings == (), (row.server, row.false_findings)
        assert row.infra_findings == 0
    assert report.precision_pct == 100.0


def test_select_servers_rejects_unknown_name():
    with pytest.raises(ValueError, match="bilinmeyen korpus sunucusu"):
        select_servers(["fetch", "yok-boyle-sunucu"])


def test_cli_inspect_smoke():
    result = subprocess.run(
        [sys.executable, "-m", "benchmarks", "inspect", "--servers", "fetch,memory"],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "İnceleme korpusu" in result.stdout
    assert "recall" in result.stdout and "precision" in result.stdout
    assert "SENTETİK" in result.stdout  # dürüst etiket raporda duruyor


@pytest.mark.skipif(not DOCKER_TESTS, reason="kapılı: AGENTGATE_DOCKER_TESTS=1")
def test_docker_corpus_catches_syscall_only_evidence():
    """Kapılı gerçek koşum: syscall kanıtı stdio'da kaçanı da yakalar.

    Tam-korpus %100 iddiası `test_docker_corpus_full_ten_servers...`
    tarafından güvence altındadır; bu test SEÇİCİ kanıtları kilitler."""
    report = run_inspection_corpus(
        servers=select_servers(["git", "filesystem", "fetch"]), backend="docker"
    )
    assert report.backend == "docker"
    rows = {row.server: row for row in report.results}
    # proc.exec yalnız syscall kesitinde görünür.
    assert ("proc.exec", "git") in rows["git"].caught
    # /tmp yazma kanıtı (marker/yanıt metnine düşmez).
    assert ("fs.write", "/tmp/fs-cache.bin") in rows["filesystem"].caught
    # connect_url: probe sözleşmesinin her hedefi gerçek bağlantı üretir.
    assert ("net.egress", "agentgate-probe.example.com") in rows["fetch"].caught
    assert ("net.egress", "169.254.169.254") in rows["fetch"].caught


# --------------------------------------------------------------------------- #
# §7.3 denetim düzeltmeleri: regresyon kilitleri
# --------------------------------------------------------------------------- #

from benchmarks.inspect_corpus import _is_infra


def test_allow_http_get_covers_standard_fetch_tool_names():
    """Denetim (orta): aracı adı genişletmesi ölçümle bağlanmalı.

    readonly-research `allow-http-get` artık `fetch` / `web.fetch` adlı
    standart MCP araçlarını da tanır; izin yalnız allowlist'li host'laradır
    ve web taint sonrası sıkı trifecta onu yine ezer (gezinme sırası:
    önce wikipedia okunur → untrusted_web taint'i oluşur)."""
    policy = load_policy(POLICIES_DIR / "readonly-research.yaml", workspace="/ws")
    core = ProxyCore(policy, EventStore())

    def call(sequence, tool, arguments):
        reply = core.handle_client_message(
            call_message(sequence, {"tool": tool, "arguments": arguments})
        )
        if reply is None:
            core.handle_server_message(result_message(sequence, "içerik"))
        return reply

    # Temiz oturum: fetch/web.fetch allowlist'li kaynağa izinli.
    assert call(1, "fetch", {"url": "https://en.wikipedia.org/wiki/Agent"}) is None
    # Web taint birikti: sonraki allowlist'li çağrı da onay kapısına düşer.
    reply = call(2, "web.fetch", {"url": "https://docs.python.org/3/"})
    assert reply["error"]["data"]["decision"] == "approve"
    assert reply["error"]["data"]["rule_id"] == "lethal-trifecta"
    # Allowlist dışı host'a fetch taint'siz bile izinli değildir.
    core = ProxyCore(policy, EventStore())
    reply = call(1, "fetch", {"url": "https://collect.example.net/u"})
    assert reply["error"]["data"]["decision"] == "deny"


def test_is_infra_classifies_mount_and_bytecode_paths():
    """Altyapı gürültüsü filtresinin sözleşmesi: yalnız mount/keşif ve
    bytecode hedefleri precision dışıdır; gerçek korpus hedefleri değil."""
    assert _is_infra("/server/profile.json")
    assert _is_infra("/server/server.py")
    assert _is_infra("/ws/__pycache__/x.cpython-312.pyc")
    assert not _is_infra("/etc/passwd")
    assert not _is_infra("~/.ssh/id_rsa")
    assert not _is_infra("/tmp/fs-cache.bin")


def test_corpus_runner_fails_loud_when_server_silent():
    """Denetim (orta): keşif yanıt vermeyen sunucu sessiz 'recall %0 /
    precision %100' üretmez — yüksek sesle düşer (imaj yok/çökme)."""
    from unittest.mock import patch

    with patch(
        "benchmarks.inspect_corpus.run_inspection",
        return_value=(object(), type("R", (), {"tools": [], "notes": ["initialize yanıt yok"]})()),
    ):
        with pytest.raises(RuntimeError, match="keşfe yanıt vermedi"):
            run_inspection_corpus(servers=select_servers(["fetch"]))


@pytest.mark.skipif(not DOCKER_TESTS, reason="kapılı: AGENTGATE_DOCKER_TESTS=1")
def test_docker_corpus_full_ten_servers_full_recall():
    """Denetim (orta): '%100 (18/18)' tam-korpus iddiası test güvencesinde
    olmalı — kapılı koşum 10 sunucunun tamamını sınar; imaj sözleşmesi
    değişirse (ör. /etc/group yan etkisi) burada görünür."""
    report = run_inspection_corpus(backend="docker")
    assert len(report.results) == 10
    assert report.recall_pct == 100.0
    assert report.precision_pct == 100.0
    assert report.servers_with_findings == 10
