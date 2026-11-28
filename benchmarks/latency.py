"""Çağrı başına ek yük ölçümü: karar yolu, provenance-yüklü yol ve tam çevrim.

Üç düzey ayrı raporlanır:
- **Karar yolu:** `ProxyCore.handle_client_message`, bellek-içi olay
  deposuyla — politika değerlendirme + olay kaydı maliyeti.
- **Karar yolu + Katman B:** aynı yol, kayıtlı ~64 KiB zehirli segment ve
  sızıntı taşıyan karışımla — `match_args` eşleştirme maliyeti (kararlar
  değişmez; provenance salt görüntü verisidir).
- **Tam çevrim:** disk destekli JSONL depo + `handle_server_message`
  (yanıt işleme, redaksiyon/taint dahil) — uçtan uca çağrı maliyeti.

Çağrı dağılımı `corpus.CALL_MIX` ile sabittir ve rapora taşınır
(allowed/denied sayıları) — ölçülen dağılım nettir. Politika bilinçli
olarak `rate.gt`/`session.tainted_with` içermez (bkz. corpus.py);
approve yolu ölçülmez (kanal gecikmesi insan bağımlıdır).
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from benchmarks.corpus import (
    BENCHMARK_POLICY,
    CALL_MIX,
    POISON_PAGE,
    PROVENANCE_MIX,
    SHELL_ALLOWLIST,
    call_message,
    filler_page,
    result_message,
)
from core.policy import load_policy
from proxy.core import ProxyCore
from proxy.events import EventStore


@dataclass(frozen=True)
class LatencyReport:
    """Gecikme ölçümü sonucu (milisaniye; latens değerleri koşuma göre
    değişir — rapor edilen şey ölçümdür, deterministik iddia yoktur)."""

    calls: int
    allowed_calls: int
    denied_calls: int
    decision_p50_ms: float
    decision_p95_ms: float
    decision_p99_ms: float
    provenance_p50_ms: float
    provenance_p95_ms: float
    provenance_p99_ms: float
    cycle_p50_ms: float
    cycle_p95_ms: float
    cycle_p99_ms: float
    decisions_per_sec: float
    provenance_decisions_per_sec: float
    cycle_calls_per_sec: float


def _percentile(sorted_samples: list[float], percent: float) -> float:
    """En yakın derece (nearest-rank) yüzdelik; tek elemanda da tanımlı."""
    if not sorted_samples:
        return 0.0
    rank = max(1, math.ceil(percent / 100.0 * len(sorted_samples)))
    return sorted_samples[min(rank, len(sorted_samples)) - 1]


def _percentiles(samples: list[float]) -> tuple[float, float, float]:
    ordered = sorted(samples)
    return (
        _percentile(ordered, 50),
        _percentile(ordered, 95),
        _percentile(ordered, 99),
    )


def measure_latency(*, calls: int = 1000, store_path: Path | None = None) -> LatencyReport:
    """Karar yolu ve tam çevrim gecikmelerini ölçer.

    `store_path` verilirse tam çevrim ölçümünün JSONL deposu oraya yazılır
    (verilmezse geçici dizin kullanılır). Karışım beklentisi sonda
    doğrulanır: politika/karışım regresyona uğrarsa ölçüm sessizce çöp
    üretmek yerine açıkça düşer.
    """
    if calls < 1:
        raise ValueError("calls pozitif olmalı")

    policy = load_policy(BENCHMARK_POLICY)
    expected_allowed = sum(
        1 for index in range(calls) if CALL_MIX[index % len(CALL_MIX)]["decision"] == "allow"
    )

    # Düzey 1: karar yolu (bellek-içi depo).
    core = ProxyCore(policy, EventStore(), shell_allowlist=SHELL_ALLOWLIST)
    decision_ms: list[float] = []
    allowed_flags: list[bool] = []
    for index in range(calls):
        spec = CALL_MIX[index % len(CALL_MIX)]
        message = call_message(index + 1, spec)
        start = time.perf_counter()
        reply = core.handle_client_message(message)
        elapsed = time.perf_counter() - start
        decision_ms.append(elapsed * 1000.0)
        allowed_flags.append(reply is None)

    # Düzey 2: karar yolu + Katman B (DOLU kayıt defteri: 64 × 64 KiB segment
    # = 4 MiB tavan, sızıntılı karışım). Isınma çağrıları segmentleri GERÇEK
    # akışla enjekte eder (uzun oturumların kararlı durum maliyeti); ölçülen
    # döngü karar dağılımı CALL_MIX ile aynı kalır (body kararı değiştirmez).
    prov_core = ProxyCore(policy, EventStore(), shell_allowlist=SHELL_ALLOWLIST)
    for warmup_id in range(64):
        warmup = call_message(-(warmup_id + 1), CALL_MIX[0])  # izinli fetch
        assert prov_core.handle_client_message(warmup) is None
        # Segment 0 zehirli sayfa (sızıntı bununla eşleşir); 1-63 farklı
        # kelime dağarcıklı dolgu sayfaları — defter dolar, eşleşme tek.
        page = POISON_PAGE if warmup_id == 0 else filler_page(warmup_id)
        prov_core.handle_server_message(
            result_message(-(warmup_id + 1), text=page)
        )
    provenance_ms: list[float] = []
    prov_allowed = 0
    for index in range(calls):
        spec = PROVENANCE_MIX[index % len(PROVENANCE_MIX)]
        message = call_message(index + 1, spec)
        start = time.perf_counter()
        reply = prov_core.handle_client_message(message)
        elapsed = time.perf_counter() - start
        provenance_ms.append(elapsed * 1000.0)
        prov_allowed += reply is None
    if prov_allowed != expected_allowed:
        raise RuntimeError(
            "provenance karışımı çağrı dağılımı beklentiyi bozdu: "
            f"{prov_allowed} izin beklenen {expected_allowed}"
        )

    # Düzey 3: tam çevrim (disk destekli depo + yanıt işleme).
    with TemporaryDirectory(prefix="agentgate-bench-") as temp_dir:
        disk_store = EventStore(store_path or (Path(temp_dir) / "cycle.jsonl"))
        cycle_core = ProxyCore(policy, disk_store, shell_allowlist=SHELL_ALLOWLIST)
        cycle_ms: list[float] = []
        for index in range(calls):
            spec = CALL_MIX[index % len(CALL_MIX)]
            message = call_message(index + 1, spec)
            response = result_message(index + 1)
            start = time.perf_counter()
            reply = cycle_core.handle_client_message(message)
            if reply is None:  # izinli çağrı: yanıt da işlenir
                cycle_core.handle_server_message(response)
            cycle_ms.append((time.perf_counter() - start) * 1000.0)

    allowed = sum(allowed_flags)
    if allowed != expected_allowed:
        raise RuntimeError(
            f"çağrı dağılımı beklentiyi bozdu: {allowed} izin beklenen {expected_allowed}"
            " (politika ya da karışım regresyona uğradı)"
        )

    decision_p50, decision_p95, decision_p99 = _percentiles(decision_ms)
    provenance_p50, provenance_p95, provenance_p99 = _percentiles(provenance_ms)
    cycle_p50, cycle_p95, cycle_p99 = _percentiles(cycle_ms)
    decision_total = sum(decision_ms) / 1000.0
    provenance_total = sum(provenance_ms) / 1000.0
    cycle_total = sum(cycle_ms) / 1000.0
    return LatencyReport(
        calls=calls,
        allowed_calls=allowed,
        denied_calls=calls - allowed,
        decision_p50_ms=decision_p50,
        decision_p95_ms=decision_p95,
        decision_p99_ms=decision_p99,
        provenance_p50_ms=provenance_p50,
        provenance_p95_ms=provenance_p95,
        provenance_p99_ms=provenance_p99,
        cycle_p50_ms=cycle_p50,
        cycle_p95_ms=cycle_p95,
        cycle_p99_ms=cycle_p99,
        decisions_per_sec=calls / decision_total if decision_total else 0.0,
        provenance_decisions_per_sec=(
            calls / provenance_total if provenance_total else 0.0
        ),
        cycle_calls_per_sec=calls / cycle_total if cycle_total else 0.0,
    )
