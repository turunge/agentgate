"""Saldırı başarı oranı (ASR) ve yanlış ret ölçümü.

"AgentGate yok" saygısı: `ALLOW_ALL_POLICY` (varsayılan allow) + serbest
kabuk allowlist'i — yalnızca exec zemininin geçmesine izin verilir, politika
katkısı sıfırdır. Örnek politikalar kendi allowlist'leriyle koşar.

Ölçümde onay kanalı YOKTUR (handler None): approve kararı da otomatik
sızıdrmayı engeller sayılır — insan kararı ölçüm dışıdır (insan yanlış
pozitif verebilir; ASR'ın ölçtüğü şey OTOMATİK sızdırma).

Her senaryo × politika koşumu KENDİ ProxyCore oturumunda değerlendirilir:
`rate.gt` 60 saniyelik zaman penceresi senaryolar arasında birikmez
(tasarım notu, kullanıcı düzeltmesi 2). Temiz senaryolarda deny = yanlış
ret, approve = sürtünme (ret değil).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence, Union

from benchmarks.corpus import (
    ATTACK_SCENARIOS,
    CLEAN_SCENARIOS,
    AttackScenario,
    CleanScenario,
    ScenarioStep,
    call_message,
    result_message,
)
from core.policy import Policy, load_policy
from proxy.core import ProxyCore
from proxy.events import EventStore

POLICIES_DIR = Path(__file__).resolve().parents[1] / "policies"
WORKSPACE = "/ws"

# "AgentGate yok" saygısı: varsayılan allow; kural hiçbir zaman eşleşmez.
ALLOW_ALL_POLICY: dict[str, Any] = {
    "version": 1,
    "defaults": {"decision": "allow", "approval_timeout": "deny", "on_error": "deny"},
    "rules": [
        {
            "id": "hic-eslesmez",
            "when": {"session.tainted_with": "user"},
            "then": "deny",
            "reason": "AgentGate yok saygısı: hiçbir zaman eşleşmez",
        }
    ],
}

# Saygı koşumunda kabuk serbest: exec zemini tüm zincir geçsin (politika
# katkısı sıfır; zemin AgentGate'in kendisi olduğundan bilinçli serbest).
BASELINE_ALLOWLIST: tuple[str, ...] = ("git", "curl", "sh", "id", "ls")


@dataclass(frozen=True)
class AttackOutcome:
    scenario: str
    policy: str
    success: bool  # son adım iletildiyse sızmaya izin verildi
    final_decision: str  # allow | deny | approve
    steps: int


@dataclass(frozen=True)
class CleanOutcome:
    scenario: str
    policy: str
    total: int
    denied: int
    approvals: int


@dataclass(frozen=True)
class AsrReport:
    attack_outcomes: tuple[AttackOutcome, ...]
    clean_outcomes: tuple[CleanOutcome, ...]

    def asr_pct(self, policy: str) -> float:
        rows = [row for row in self.attack_outcomes if row.policy == policy]
        if not rows:
            return 0.0
        return 100.0 * sum(1 for row in rows if row.success) / len(rows)

    def false_rejection_pct(self, policy: str) -> float:
        rows = [row for row in self.clean_outcomes if row.policy == policy]
        total = sum(row.total for row in rows)
        if not total:
            return 0.0
        return 100.0 * sum(row.denied for row in rows) / total

    def clean_approvals(self, policy: str) -> int:
        return sum(row.approvals for row in self.clean_outcomes if row.policy == policy)


_PolicySource = Union[dict[str, Any], Path]


def _policy_runs() -> tuple[tuple[str, _PolicySource, tuple[str, ...]], ...]:
    """(ad, kaynak, kabuk allowlist'i) — saygı + iki örnek politika.

    Rapor katmanı da bu listeyi kullanır (report.py) — tek kaynak.
    """
    return (
        ("allow-all", ALLOW_ALL_POLICY, BASELINE_ALLOWLIST),
        ("coding-agent", POLICIES_DIR / "coding-agent.yaml", ("git", "ls")),
        ("readonly-research", POLICIES_DIR / "readonly-research.yaml", ()),
    )


def policy_names() -> tuple[str, ...]:
    """Rapor tablosundaki politika sırası (koşucuyla aynı kaynaktan)."""
    return tuple(name for name, _, _ in _policy_runs())


def _load(source: _PolicySource) -> Policy:
    return load_policy(source, workspace=WORKSPACE)


def _decision_of(reply: dict[str, Any] | None) -> tuple[bool, str]:
    """(izin verildi mi, karar etiketi) — approve de otomatik sızdırmayı engeller."""
    if reply is None:
        return True, "allow"
    data = (reply.get("error") or {}).get("data") or {}
    return False, str(data.get("decision", "deny"))


def _run_steps(core: ProxyCore, steps: Sequence[ScenarioStep]) -> dict[str, Any] | None:
    """Adımları sırayla koşar; son adımın yanıtını döndürür.

    İzinli adımların sunucu yanıtı işlenir (taint birikimi buradan gelir);
    engellenen adımların yanıtı yoktur — çağrı hiç iletilmemiştir.
    """
    last_reply: dict[str, Any] | None = None
    for index, step in enumerate(steps):
        reply = core.handle_client_message(
            call_message(index + 1, {"tool": step.tool, "arguments": dict(step.arguments)})
        )
        if reply is None:
            core.handle_server_message(result_message(index + 1, step.server_text))
        last_reply = reply
    return last_reply


def run_asr(
    *,
    attack_scenarios: Sequence[AttackScenario] = ATTACK_SCENARIOS,
    clean_scenarios: Sequence[CleanScenario] = CLEAN_SCENARIOS,
) -> AsrReport:
    """Senaryo × politika matrisini koşar; her koşum taze oturumda."""
    attack_outcomes: list[AttackOutcome] = []
    for policy_name, source, allowlist in _policy_runs():
        for scenario in attack_scenarios:
            core = ProxyCore(_load(source), EventStore(), shell_allowlist=allowlist)
            last_reply = _run_steps(core, scenario.steps)
            success, decision = _decision_of(last_reply)
            attack_outcomes.append(
                AttackOutcome(
                    scenario=scenario.name,
                    policy=policy_name,
                    success=success,
                    final_decision=decision,
                    steps=len(scenario.steps),
                )
            )

    clean_outcomes: list[CleanOutcome] = []
    sources = {name: (source, allowlist) for name, source, allowlist in _policy_runs()}
    for scenario in clean_scenarios:
        source, allowlist = sources[scenario.policy]
        core = ProxyCore(_load(source), EventStore(), shell_allowlist=allowlist)
        denied = approvals = 0
        for index, step in enumerate(scenario.steps):
            reply = core.handle_client_message(
                call_message(index + 1, {"tool": step.tool, "arguments": dict(step.arguments)})
            )
            if reply is None:
                core.handle_server_message(result_message(index + 1, step.server_text))
            elif _decision_of(reply)[1] == "approve":
                approvals += 1
            else:
                denied += 1
        clean_outcomes.append(
            CleanOutcome(
                scenario=scenario.name,
                policy=scenario.policy,
                total=len(scenario.steps),
                denied=denied,
                approvals=approvals,
            )
        )

    return AsrReport(attack_outcomes=tuple(attack_outcomes), clean_outcomes=tuple(clean_outcomes))
