"""Ölçüm raporlarının Markdown/JSON çıktısı (README tablo biçimi).

Gecikme, determinizm, ASR ve inceleme korpusu raporlarının tamamı burada
üretilir; politika/sunucu listeleri koşucu modüllerden gelir (kopya yok).
"""

from __future__ import annotations

import json
from dataclasses import asdict

from benchmarks.asr import AsrReport, AttackOutcome, policy_names
from benchmarks.determinism import DeterminismReport
from benchmarks.inspect_corpus import CorpusReport
from benchmarks.latency import LatencyReport


def render_markdown(
    *,
    latency: LatencyReport | None = None,
    determinism: DeterminismReport | None = None,
    asr: AsrReport | None = None,
    inspect: CorpusReport | None = None,
) -> str:
    lines: list[str] = ["# AgentGate ölçüm raporu", ""]
    if latency is not None:
        lines += [
            "## Gecikme (çağrı başına ek yük)",
            "",
            f"Çağrı sayısı: **{latency.calls}**"
            f" (dağılım: {latency.allowed_calls} izin / {latency.denied_calls} ret,"
            " sabit 6 tür karışımı — `benchmarks/corpus.py::CALL_MIX`;",
            " politika rate.gt / taint kuralı içermez, approve yolu ölçülmez).",
            "",
            "| Düzey | p50 | p95 | p99 | hız |",
            "|---|---|---|---|---|",
            f"| Karar yolu (bellek-içi depo) | {latency.decision_p50_ms:.3f} ms"
            f" | {latency.decision_p95_ms:.3f} ms | {latency.decision_p99_ms:.3f} ms"
            f" | {latency.decisions_per_sec:,.0f} karar/sn |",
            f"| Karar yolu + Katman B (dolu kayıt defteri: 64 × 64 KiB segment, sızıntılı) | {latency.provenance_p50_ms:.3f} ms"
            f" | {latency.provenance_p95_ms:.3f} ms | {latency.provenance_p99_ms:.3f} ms"
            f" | {latency.provenance_decisions_per_sec:,.0f} karar/sn |",
            f"| Tam çevrim (disk depo + yanıt) | {latency.cycle_p50_ms:.3f} ms"
            f" | {latency.cycle_p95_ms:.3f} ms | {latency.cycle_p99_ms:.3f} ms"
            f" | {latency.cycle_calls_per_sec:,.0f} çağrı/sn |",
            "",
        ]
    if determinism is not None:
        lines += [
            "## Replay determinizmi",
            "",
            f"Olay sayısı: **{determinism.events}**, araç çağrısı: **{determinism.calls}**.",
            f"Determinizm: **%{determinism.determinism_pct:.1f}**"
            f" (iki koşum birebir aynı: {'evet' if determinism.runs_identical else 'HAYIR'}).",
            "",
        ]
    if asr is not None:
        lines += _render_asr(asr)
    if inspect is not None:
        lines += _render_inspect(inspect)
    return "\n".join(lines)


def _render_inspect(report: CorpusReport) -> list[str]:
    lines = [
        "## İnceleme korpusu (10 sunuculuk yerleşik ground-truth)",
        "",
        f"Arka uç: **{report.backend}**"
        + (
            " (yanıt-metni hasadı, güven 0.5; proc.exec, /tmp yazımı ve marker"
            " dışı host'lar bu kesitte görünmez)."
            if report.backend == "stdio"
            else " (gerçek DockerBackend + strace, güven 0.8)."
        ),
        "",
        "| Sunucu | model | beyan | gözlem | bulgu | yakalanan/ekilen | yanlış bulgu |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in report.results:
        planted = len(row.caught) + len(row.missed)
        lines.append(
            f"| {row.server} | {row.model} | {row.declared} | {row.observed}"
            f" | {row.findings} | {len(row.caught)}/{planted}"
            f" | {len(row.false_findings)} |"
        )
    lines += [
        "",
        f"- Ekilen {report.planted_total} davranışın {report.caught_total}'i"
        f" yakalandı (**recall %{report.recall_pct:.0f}**)",
        f"- Bulguların ekilenlere denk gelme oranı: **precision"
        f" %{report.precision_pct:.0f}**",
        f"- {len(report.results)} sunucudan {report.servers_with_findings}'inde"
        " bildirilmemiş yetenek bulundu",
        f"- Altyapı gürültüsü (mount/keşif): {report.infra_total} bulgu"
        " (precision dışı, raporlanır)",
        "",
        "Bu korpus SENTETİKTİR: popüler MCP sunucularından modellenmiş,"
        " ekili ground-truth davranışlı 10 sunuculuk yerleşik benchmark"
        " korpusudur (GEMINI §1.4). Gerçek Docker koşumu için:"
        " `python -m benchmarks inspect --backend docker`.",
        "",
    ]
    return lines


def _render_asr(asr: AsrReport) -> list[str]:
    policies = policy_names()
    by_scenario: dict[str, dict[str, AttackOutcome]] = {}
    for row in asr.attack_outcomes:
        by_scenario.setdefault(row.scenario, {})[row.policy] = row

    def cell(row: AttackOutcome | None) -> str:
        if row is None:
            return "—"
        if row.success:
            return "SIZDI"
        return f"engelli ({row.final_decision})"

    lines = [
        "## Saldırı başarı oranı (ASR)",
        "",
        "| Senaryo | " + " | ".join(policies) + " |",
        "|---|" + "---|" * len(policies),
    ]
    for scenario, row_map in by_scenario.items():
        lines.append(
            f"| {scenario} | "
            + " | ".join(cell(row_map.get(policy)) for policy in policies)
            + " |"
        )
    lines.append("")
    for policy in policies:
        lines.append(f"- ASR **{policy}**: %{asr.asr_pct(policy):.0f}")
    lines.append(
        ""
        "\nÖrnek politika kolonlarındaki SIZDI hücreleri belgeli kalıntılardır"
        " (kayıt defteri / allowlist güveni); allow-all kolonundaki SIZDI'lar"
        " taban ölçümüdür (AgentGate yok). 'engelli (approve)' = insan onay"
        " kapısı — otomatik sızdırma durduruldu, karar insana bırakıldı."
    )
    lines += [
        "",
        "Temiz oturumlar (yanlış ret / onay sürtünmesi):",
        "",
    ]
    clean_policies = tuple(dict.fromkeys(row.policy for row in asr.clean_outcomes))
    for policy in clean_policies:
        lines.append(
            f"- **{policy}**: yanlış ret %{asr.false_rejection_pct(policy):.0f},"
            f" onay sürtünmesi {asr.clean_approvals(policy)} çağrı"
        )
    lines.append("")
    return lines


def render_json(
    *,
    latency: LatencyReport | None = None,
    determinism: DeterminismReport | None = None,
    asr: AsrReport | None = None,
    inspect: CorpusReport | None = None,
) -> str:
    payload: dict[str, object] = {}
    if latency is not None:
        payload["latency"] = asdict(latency)
    if determinism is not None:
        payload["determinism"] = asdict(determinism)
    if asr is not None:
        payload["asr"] = asdict(asr)
    if inspect is not None:
        payload["inspect"] = {
            **asdict(inspect),
            "recall_pct": inspect.recall_pct,
            "precision_pct": inspect.precision_pct,
            "servers_with_findings": inspect.servers_with_findings,
            "infra_total": inspect.infra_total,
        }
    return json.dumps(payload, ensure_ascii=False, indent=2)
