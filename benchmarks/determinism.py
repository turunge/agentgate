"""Replay determinizmi ölçümü: aynı olay + aynı politika = aynı karar.

Üretken oturum (`corpus.CALL_MIX` dönüşümüyle, bellek-içi depoda) AYNI
politika İKİ KEZ replay edilir: değişmez (ii)'nin ölçümü — determinizm
yüzdesi ve iki koşumun birebir eşitliği. Kabuk allowlist'i replay'e de
aynen verilir; aksi halde yapay karar farkı doğardı (izolasyon notu:
corpus.py). rate.gt kuralı içerilmediğinden 60 saniyelik zaman penceresi
determinizm ölçümünü bulandırmaz.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from benchmarks.corpus import (
    BENCHMARK_POLICY,
    CALL_MIX,
    SHELL_ALLOWLIST,
    call_message,
    result_message,
)
from core.policy import Policy, load_policy
from proxy.core import ProxyCore
from proxy.events import EventStore
from proxy.replay import replay


@dataclass(frozen=True)
class DeterminismReport:
    events: int
    calls: int
    determinism_pct: float
    runs_identical: bool


def _generate_session(policy: Policy, *, events: int) -> EventStore:
    """CALL_MIX dönüşümüyle deterministik oturum üretir (events alt sınırı)."""
    store = EventStore()
    core = ProxyCore(policy, store, shell_allowlist=SHELL_ALLOWLIST)
    index = 0
    while len(store.events) < events:
        spec = CALL_MIX[index % len(CALL_MIX)]
        reply = core.handle_client_message(call_message(index + 1, spec))
        if reply is None:
            core.handle_server_message(result_message(index + 1))
        index += 1
    return store


def run_determinism(*, events: int = 1000) -> DeterminismReport:
    """Üretken oturumu aynı politikayla iki kez replay eder."""
    if events < 1:
        raise ValueError("events pozitif olmalı")

    policy = load_policy(BENCHMARK_POLICY)
    store = _generate_session(policy, events=events)

    first = replay(store.events, policy, shell_allowlist=SHELL_ALLOWLIST)
    second = replay(store.events, policy, shell_allowlist=SHELL_ALLOWLIST)

    total = first.total_calls
    unchanged = total - len(first.changed)
    determinism_pct = 100.0 * unchanged / total if total else 100.0
    return DeterminismReport(
        events=len(store.events),
        calls=total,
        determinism_pct=determinism_pct,
        runs_identical=first == second,
    )
