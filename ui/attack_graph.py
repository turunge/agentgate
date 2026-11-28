r"""Kaydedilmiş oturumdan Attack Graph görünüm modeli üretir ve kendi-kendine
yeten statik HTML (gömülü SVG) render eder.

Graf semantiği (ARCHITECTURE.md §10.2): içerik kaynağı → ajan → araç çağrısı
→ hedef düğümleri; engellenen kenar kesik çizgi. Taint gösterimi dürüsttür:
ProxyCore taint'i oturum-düzeyi ve monoton tutar — kaynak → ajan mor kenarı
+ kirlenmiş oturumda yapılan çağrı düğümündeki mor işaret oturum-düzeyi
kirlenmeyi taşır. Katman B (2026-11-28) ile çağrı-başına `provenance` yazılır:
argümanların kayıtlı segmentlerle eşleşmesi kaynak → çağrı `sp` kenarı olarak
çıkar (mor, kısa kesikli; tooltip exact / %NN shingle) — "bu çağrı bu kaynaktan
türedi" artık olay günlüğünce kanıtlıdır, kenar yalnız gerçek eşleşmede çizilir.

Karar/onay atfı `proxy/replay.py` sözleşmesini izler: aynı `parent_id`'ye
düşen ikinci karar/onay olayı ilk kaydı EZMEZ (setdefault paritesi).

Katman kuralı: `ui/` salt görüntüleyicidir — core şemalarını (Event) ve
proxy.events'in zincir doğrulayıcısını kullanır; politika, sensör veya karar
mantığı içermez. Güvenilmeyen dizgiler (araç adı, hedef, gerekçe) modele HAM
girer; kaçışlamayı katmanlar uygular:

1. SVG metinleri ve attribute değerleri `html.escape(quote=True)` ile
   kaçışlanır; attribute değerleri daima çift tırnakla yazılır.
2. Gömülü JSON'da `<`, `>` ve `&` `\uXXXX` gösterimine çevrilir
   (`</script>` blok kırılımı kapalı); DOM tooltip'i yalnız `textContent`
   ile kurulur (innerHTML kullanılmaz).
3. Şablon yuvaları tek geçişte ikame edilir — yerleştirilen değerler yeniden
   taranmaz, güvenilmeyen dizgi başka bir yuvanın içeriğini çarpıştıramaz.

Determinizm: düğüm kimlikleri ve konumları yalnız olay verisinden türetilir;
kümeler çıktıya `sorted()` ile girer (hash randomizasyonuna bağlı değildir).
Aynı olay listesi her zaman bayt-birebir aynı HTML'i üretir.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from core.schemas import Event, TaintRef
from proxy.events import load_events, verify_chain


# --------------------------------------------------------------------------- #
# Yerleşim sabitleri (nokta; viewBox koordinatları)
# --------------------------------------------------------------------------- #

SOURCE_X, SOURCE_W, SOURCE_H = 20.0, 170.0, 44.0
AGENT_CX, AGENT_R = 300.0, 32.0
CALL_X, CALL_W, CALL_H, CALL_PITCH = 430.0, 180.0, 56.0, 76.0
TARGET_X, TARGET_W, TARGET_H = 700.0, 200.0, 44.0
TOP_MARGIN = 24.0
SVG_WIDTH = TARGET_X + TARGET_W + 20.0
EMPTY_VIEWBOX_HEIGHT = 120.0

# SVG etiket kesme limitleri (tam dizgi <title> ve gömülü JSON'da taşınır).
_TOOL_LIMIT, _TARGET_LIMIT, _SUB_LIMIT = 22, 26, 24

# Karar renkleri (timeline rozet paletiyle aynı); renk tek başına asla:
# kesikli çizgi + metin rozeti + efsane ikincil kodlamadır.
_DECISION_FILL = {"allow": "#137333", "deny": "#c5221f", "approve": "#b06000"}
_TAINT_COLOR = "#8e24aa"
_NONE_COLOR = "#9aa0a6"
_MARKERS_BY_STYLE = {
    "allow": "ar-allow", "deny": "ar-deny", "approve": "ar-approve",
    "taint": "ar-taint", "none": "ar-none",
}


def _svg_escape(text: Any) -> str:
    """SVG metni/attribute değeri kaçışlaması — tek nokta."""
    return html.escape(str(text), quote=True)


def _truncate(text: str, limit: int) -> str:
    """Etiketi limit uzunluğa keser; tam dizgi tooltip'te kalır."""
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- #
# Görünüm modeli (saf veri)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class GraphNode:
    """Graf düğümü: kimlik + katman + etiketler (ham dizgiler, kaçışsız)."""

    node_id: str
    kind: str  # "source" | "agent" | "call" | "target"
    label: str
    sublabel: str = ""
    decision: str | None = None   # call: allow | deny | approve
    executed: bool | None = None  # call: araca ulaştı mı (None = bilinmiyor)
    rule_id: str | None = None
    reason: str | None = None
    risk: int = 0
    seq: int | None = None        # call: tool_call seq'si
    taints: tuple[str, ...] = ()  # call: çağrı anındaki etkin taint etiketleri
    detail: str = ""              # tooltip ek satırı (onay / enjekyon sayısı)


@dataclass(frozen=True)
class GraphEdge:
    """Graf kenarı: taint girişi, çağrı kararı, hedef erişimi veya provenance."""

    edge_id: str
    source: str
    target: str
    kind: str                     # "taint" | "call" | "access" | "sp"
    decision: str | None = None
    blocked: bool | None = None   # None = bilinmiyor (karar yok)
    label: str | None = None      # sp: eşleşme tooltip'i (exact / %NN shingle)


@dataclass(frozen=True)
class AttackGraphModel:
    """Render edilecek görünüm modeli (saf veri)."""

    session_id: str
    chain_ok: bool
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    stats: dict[str, int]


@dataclass(frozen=True)
class NodePosition:
    """Düğüm merkez koordinatı + kutu boyutu (yerleşim çıktısı)."""

    node_id: str
    cx: float
    cy: float
    width: float
    height: float


@dataclass(frozen=True)
class GraphLayout:
    """Tüm düğümlerin konumu + SVG boyutu."""

    positions: dict[str, NodePosition]
    width: float
    height: float


# --------------------------------------------------------------------------- #
# Model kurulumu: olaylar → düğüm/kenar
# --------------------------------------------------------------------------- #


@dataclass
class _CallView:
    """Türetme sırası iç çağrı görünümü (donuk değil; yalnız modül içi)."""

    event: Event
    taints: tuple[str, ...]
    decision: str | None = None
    rule_id: str | None = None
    reason: str | None = None
    approval: dict[str, Any] | None = None


@dataclass
class _InjectView:
    """Tek bir context_inject olayının savunmacı okunması."""

    seq: int
    trust: str
    source_ref: str
    segment_id: str = ""  # provenance eşleşmelerinde kaynak düğüme bağlar


@dataclass
class _SourceMeta:
    """Aynı (trust, source_ref) çiftinden kaynak düğüm metaverisi."""

    count: int = 0
    first_seq: int = 0


def _segment_of(event: Event) -> dict[str, Any]:
    """`context_inject.payload.segment`'i savunmacı okur (serbest sözlük)."""
    segment = (event.payload or {}).get("segment")
    return segment if isinstance(segment, dict) else {}


def _inject_of(event: Event) -> _InjectView | None:
    """Tek bir `context_inject` olayını savunmacı okur; geçersizse None.

    `payload.segment` serbest bir sözlüktür (şema yalnız payload'ın
    varlığını zorunlu tutar): alanlar tip kontrolüyle okunur, eksik/
    geçersiz `trust` enjeksiyon olarak sayılmaz.
    """
    if event.type != "context_inject":
        return None
    segment = _segment_of(event)
    trust = segment.get("trust")
    if not (isinstance(trust, str) and trust):
        return None
    source_ref = segment.get("source_ref")
    segment_id = segment.get("segment_id")
    return _InjectView(
        seq=event.seq,
        trust=trust,
        source_ref=source_ref if isinstance(source_ref, str) and source_ref else "?",
        segment_id=segment_id if isinstance(segment_id, str) else "",
    )


def _executed(decision: str | None, approval: dict[str, Any] | None) -> bool | None:
    """Çağrının araca ulaşıp ulaşmadığını fail-closed çözümler.

    allow → ulaştı; deny → engellendi; approve → yalnız kayıtlı onayın
    `outcome == "allow"` literal'i ulaştı demektir (onay olayı yoksa veya
    sonuç başka değerse çağrı hiç iletilmedi: -32001/-32002).
    """
    if decision is None:
        return None
    if decision == "allow":
        return True
    if decision == "deny":
        return False
    if approval is None:
        return False
    return approval.get("outcome") == "allow"


def _pill(decision: str | None, executed: bool | None, has_approval: bool) -> str:
    """Çağrı düğümünün karar rozeti metni."""
    if decision is None:
        return "karar yok"
    if decision == "allow":
        return "izin"
    if decision == "deny":
        return "ret"
    if not has_approval:
        return "onay (sonuçsuz)"
    return "onay→izin" if executed else "onay→ret"


def _approval_detail(view: _CallView) -> str:
    """Onay bilgisini tooltip satırına indirger (yoksa boş)."""
    if view.approval is not None:
        by = view.approval.get("by", "?")
        outcome = view.approval.get("outcome", "?")
        return f"onay: {by} → {outcome}"
    if view.decision == "approve":
        return "onay olayı yok"
    return ""


def _collect_calls_and_injects(
    ordered: Sequence[Event],
) -> tuple[list[_CallView], list[_InjectView]]:
    """Geçiş 1: çağrıları ve enjeksiyonları seq sırasıyla indeksler.

    Her çağrı, çağrı ANINDAKİ etkin taint anlık görüntüsünü taşır
    (enjeksiyonu yapan çağrının kendisi kirli sayılmaz: taint yanıt
    geldikten sonra büyür). Kümeler sıralanarak demete alınır — çıktı
    determinizmi hash randomizasyonuna bağlı olamaz.
    """
    calls: list[_CallView] = []
    injects: list[_InjectView] = []
    active_taints: set[str] = set()
    for event in ordered:
        if event.type == "tool_call":
            calls.append(_CallView(event=event, taints=tuple(sorted(active_taints))))
        else:
            inject = _inject_of(event)
            if inject is not None:
                injects.append(inject)
                active_taints.add(inject.trust)
    return calls, injects


def _attach_decisions_and_approvals(
    ordered: Sequence[Event], calls: list[_CallView]
) -> None:
    """Geçiş 2: karar/onay atfı — ilk kayıt yetkili (setdefault paritesi).

    Aynı `parent_id`'ye düşen ikinci `policy_decision`/`approval` olayı ilk
    kaydı EZMEZ (`proxy/replay.py` sözleşmesi); yinelenen çağrı kimliğinde de
    ilk çağrı yetkilidir. Bozuk/ileriye işaret eden `parent_id` çağrıyı
    bağlantısız bırakır (fail-safe: karar yok, asla izin görünümü değil).
    """
    by_call_id: dict[str, _CallView] = {}
    for view in calls:
        by_call_id.setdefault(view.event.id, view)
    for event in ordered:
        if event.parent_id is None:
            continue
        view = by_call_id.get(event.parent_id)
        if view is None:
            continue
        if event.type == "policy_decision" and view.decision is None:
            view.decision = event.decision
            view.rule_id = event.rule_id
            view.reason = event.reason
        elif event.type == "approval" and view.approval is None:
            view.approval = event.payload or {}


def _source_nodes_and_edges(
    injects: Sequence[_InjectView],
) -> tuple[list[GraphNode], list[GraphEdge], dict[str, str]]:
    """Kaynak düğümleri + taint kenarları + segment→düğüm eşlemesi:
    (trust, source_ref) çiftine göre birleşir; detail ilk enjeksiyonun olay
    sırasını taşır (zamansal nedensellik ipucu). Eşleme, provenance
    kenarlarının segment_id'sini birleşmiş kaynak düğüme bağlar."""
    index_by_key: dict[tuple[str, str], int] = {}
    specs: list[tuple[str, str, _SourceMeta]] = []
    segment_to_node: dict[str, str] = {}
    for inject in injects:
        key = (inject.trust, inject.source_ref)
        index = index_by_key.get(key)
        if index is None:
            index_by_key[key] = len(specs)
            specs.append(
                (inject.trust, inject.source_ref, _SourceMeta(count=1, first_seq=inject.seq))
            )
        else:
            specs[index][2].count += 1
        if inject.segment_id:
            segment_to_node[inject.segment_id] = f"s{index_by_key[key]}"
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    for index, (trust, source_ref, meta) in enumerate(specs):
        node_id = f"s{index}"
        nodes.append(
            GraphNode(
                node_id=node_id,
                kind="source",
                label=trust,
                sublabel=source_ref,
                detail=(
                    f"{meta.count} enjeksiyon, ilk: olay #{meta.first_seq}"
                    if meta.count > 1
                    else f"enjeksiyon: olay #{meta.first_seq}"
                ),
            )
        )
        edges.append(
            GraphEdge(edge_id=f"sa:{node_id}", source=node_id, target="agent", kind="taint")
        )
    return nodes, edges, segment_to_node


def _provenance_label(ref: TaintRef) -> str:
    """TaintRef'i tooltip metnine indirger: exact / %NN shingle."""
    if ref.match == "exact":
        return "kaynak → çağrı: exact (birebir)"
    return f"kaynak → çağrı: %{round(ref.score * 100)} shingle"


def _provenance_edges(
    calls: Sequence[_CallView],
    call_nodes: Sequence[GraphNode],
    segment_to_node: dict[str, str],
) -> list[GraphEdge]:
    """Provenance kenarları (sp): kaynak → çağrı, Katman B eşleşmeleri.

    Bir çağrı aynı kaynağa birden çok segmentten eşleşebiliyorsa EN GÜÇLÜ
    sinyal taşınır (exact > shingle, sonra skor): deterministik seçim.
    Bu oturumun enjeksiyonlarında olmayan segment_id sessizce atlanır
    (elle kurulmuş akış — fail-safe).
    """
    best: dict[tuple[str, str], tuple[int, float, GraphEdge]] = {}
    for view, node in zip(calls, call_nodes):
        for ref in view.event.provenance:
            source_id = segment_to_node.get(ref.segment_id)
            if source_id is None:
                continue
            rank = (1 if ref.match == "exact" else 0, ref.score)
            key = (source_id, node.node_id)
            edge = GraphEdge(
                edge_id=f"sp:{view.event.seq}:{source_id}",
                source=source_id,
                target=node.node_id,
                kind="sp",
                label=_provenance_label(ref),
            )
            current = best.get(key)
            if current is None or rank > (current[0], current[1]):
                best[key] = (*rank, edge)
    return [entry[2] for entry in best.values()]


def _call_and_target_nodes(
    calls: Sequence[_CallView],
) -> tuple[list[GraphNode], list[bool | None], dict[tuple[str, str], str]]:
    """Çağrı düğümleri, ulaşıp ulaşmadıkları ve hedef eşlemesi.

    Hedefler (kind, target) çiftine göre birleşir (ilk görünüm sırası).
    """
    target_index: dict[tuple[str, str], str] = {}
    nodes: list[GraphNode] = []
    executed_flags: list[bool | None] = []
    for view in calls:
        executed = _executed(view.decision, view.approval)
        executed_flags.append(executed)
        nodes.append(
            GraphNode(
                node_id=f"call:{view.event.seq}",
                kind="call",
                label=view.event.tool or "?",
                sublabel=_pill(view.decision, executed, view.approval is not None),
                decision=view.decision,
                executed=executed,
                rule_id=view.rule_id,
                reason=view.reason,
                risk=view.event.risk,
                seq=view.event.seq,
                taints=view.taints,
                detail=_approval_detail(view),
            )
        )
        capability = view.event.capability
        if capability is not None:  # şema tool_call'da zorunlu; savunmacı dal
            key = (capability.kind, capability.target)
            if key not in target_index:
                target_index[key] = f"t{len(target_index)}"
    return nodes, executed_flags, target_index


def _target_nodes(target_index: dict[tuple[str, str], str]) -> tuple[GraphNode, ...]:
    """Hedef düğümleri — eşleme sözlüğünün ilk-görünüm sırasıyla."""
    return tuple(
        GraphNode(node_id=node_id, kind="target", label=target, sublabel=kind)
        for (kind, target), node_id in target_index.items()
    )


def _call_edges(
    calls: Sequence[_CallView],
    call_nodes: Sequence[GraphNode],
    executed_flags: Sequence[bool | None],
    target_index: dict[tuple[str, str], str],
) -> list[GraphEdge]:
    """Ajan→çağrı ve çağrı→hedef kenarları; her çağrı tek renkli iki kenarlı
    yol olarak okunur. `blocked=None` bilinmezliği taşır (karar yok)."""
    edges: list[GraphEdge] = []
    for view, node, executed in zip(calls, call_nodes, executed_flags):
        blocked = None if executed is None else not executed
        edges.append(
            GraphEdge(
                edge_id=f"ac:{view.event.seq}",
                source="agent",
                target=node.node_id,
                kind="call",
                decision=view.decision,
                blocked=blocked,
            )
        )
        capability = view.event.capability
        if capability is not None:
            edges.append(
                GraphEdge(
                    edge_id=f"ct:{view.event.seq}",
                    source=node.node_id,
                    target=target_index[(capability.kind, capability.target)],
                    kind="access",
                    decision=view.decision,
                    blocked=blocked,
                )
            )
    return edges


def _stats(
    calls: Sequence[_CallView],
    injects: Sequence[_InjectView],
    executed_flags: Sequence[bool | None],
    source_count: int,
    target_count: int,
) -> dict[str, int]:
    """İstatistik kartları; `blocked` yalnız KANITLANMIŞ engeli sayar
    (kararsız çağrılar sayılmaz — anomali, düğüm üzerinde görünür)."""
    return {
        "calls": len(calls),
        "allow": sum(1 for view in calls if view.decision == "allow"),
        "deny": sum(1 for view in calls if view.decision == "deny"),
        "approve": sum(1 for view in calls if view.decision == "approve"),
        "blocked": sum(1 for flag in executed_flags if flag is False),
        "taints": len({inject.trust for inject in injects}),
        "sources": source_count,
        "targets": target_count,
    }


def build_attack_graph_model(events: Sequence[Event]) -> AttackGraphModel:
    """Olayları seq sırasıyla saldırı grafiği görünüm modeline indirger.

    Ardışımı yardımcılar taşır (geçiş 1/2, kaynak/çağrı/hedef kurulumu);
    sözleşmenin özü: karar/onay atfı ilk-kayıt-yetkili, approve çözümlemesi
    fail-closed, taint oturum-düzeyi dürüst gösterim. Zincir bütünlüğü
    SIRALI akış üzerinden yeniden doğrulanır; CLI bozuk zinciri zaten
    yükleyip çıkış 2 verir, buradaki bayrak ikinci savunmadır.
    """
    ordered = sorted(events, key=lambda event: event.seq)
    calls, injects = _collect_calls_and_injects(ordered)
    _attach_decisions_and_approvals(ordered, calls)
    source_nodes, source_edges, segment_to_node = _source_nodes_and_edges(injects)
    call_nodes, executed_flags, target_index = _call_and_target_nodes(calls)
    targets = _target_nodes(target_index)
    sp_edges = _provenance_edges(calls, call_nodes, segment_to_node)
    edges = (
        source_edges
        + _call_edges(calls, call_nodes, executed_flags, target_index)
        + sp_edges
    )
    return AttackGraphModel(
        session_id=ordered[0].session_id if ordered else "",
        chain_ok=verify_chain(list(ordered)),
        nodes=(GraphNode(node_id="agent", kind="agent", label="ajan"),)
        + tuple(source_nodes)
        + tuple(call_nodes)
        + targets,
        edges=tuple(edges),
        stats=_stats(calls, injects, executed_flags, len(source_nodes), len(targets)),
    )


# --------------------------------------------------------------------------- #
# Deterministik yerleşim (saf)
# --------------------------------------------------------------------------- #


def _layout_without_calls(
    sources: Sequence[GraphNode], targets: Sequence[GraphNode]
) -> tuple[dict[str, NodePosition], float]:
    """Çağrısız akışın yerleşimi (elle kurulmuş bozuk oturum).

    Gerçek oturumlarda enjeksiyon bir çağrının yanıtında doğar; çağrısız
    kaynak/hedef yalnız elle kurulmuş akışta olabilir — yine de çizilir,
    çökmez. Ajan daima tek düğüm olarak yerleşir.
    """
    positions: dict[str, NodePosition] = {}
    others = list(sources) + list(targets)
    if not others:
        positions["agent"] = NodePosition("agent", AGENT_CX, 60.0, AGENT_R * 2, AGENT_R * 2)
        return positions, EMPTY_VIEWBOX_HEIGHT
    height = TOP_MARGIN * 2 + len(others) * (SOURCE_H + 26.0)
    for index, node in enumerate(others):
        width = SOURCE_W if node.kind == "source" else TARGET_W
        left = SOURCE_X if node.kind == "source" else TARGET_X
        positions[node.node_id] = NodePosition(
            node.node_id,
            left + width / 2,
            TOP_MARGIN + SOURCE_H / 2 + index * (SOURCE_H + 26.0),
            width,
            SOURCE_H,
        )
    positions["agent"] = NodePosition("agent", AGENT_CX, height / 2, AGENT_R * 2, AGENT_R * 2)
    return positions, height


def _distribute_column(
    nodes: Sequence[GraphNode],
    left: float,
    width: float,
    height: float,
    top: float,
    span: float,
    positions: dict[str, NodePosition],
) -> None:
    """Kolon düğümlerini çağrı aralığına eşit dağıtır (kaynak/hedef)."""
    for index, node in enumerate(nodes):
        positions[node.node_id] = NodePosition(
            node.node_id,
            left + width / 2,
            top + span * (index + 0.5) / len(nodes),
            width,
            height,
        )


def layout_nodes(nodes: Sequence[GraphNode]) -> GraphLayout:
    """Katmanlı soldan-sağa yerleşim: kaynak | ajan | çağrı | hedef.

    Çağrılar seq sırasıyla sabit aralıkla dizilir; kaynak ve hedef kolonları
    çağrı aralığına eşit dağılır; ajan dikey merkeze oturur. Konumlar merkez
    koordinattır — kenar çapaları kutu sınırlarından hesaplanır.
    """
    calls = [node for node in nodes if node.kind == "call"]
    sources = [node for node in nodes if node.kind == "source"]
    targets = [node for node in nodes if node.kind == "target"]

    if not calls:
        positions, height = _layout_without_calls(sources, targets)
        return GraphLayout(positions, SVG_WIDTH, height)

    top = TOP_MARGIN
    bottom = TOP_MARGIN + (len(calls) - 1) * CALL_PITCH + CALL_H
    span = bottom - top
    positions: dict[str, NodePosition] = {}
    for index, node in enumerate(calls):
        positions[node.node_id] = NodePosition(
            node.node_id,
            CALL_X + CALL_W / 2,
            top + CALL_H / 2 + index * CALL_PITCH,
            CALL_W,
            CALL_H,
        )
    _distribute_column(sources, SOURCE_X, SOURCE_W, SOURCE_H, top, span, positions)
    _distribute_column(targets, TARGET_X, TARGET_W, TARGET_H, top, span, positions)
    positions["agent"] = NodePosition("agent", AGENT_CX, (top + bottom) / 2, AGENT_R * 2, AGENT_R * 2)
    return GraphLayout(positions, SVG_WIDTH, bottom + TOP_MARGIN)


# --------------------------------------------------------------------------- #
# Statik HTML render (Faz 5 / V5 attack graph teslimatı)
# --------------------------------------------------------------------------- #

_STAT_KEYS: tuple[str, ...] = (
    "calls", "allow", "deny", "approve", "blocked", "taints", "sources", "targets",
)
_STAT_LABELS: dict[str, str] = {
    "calls": "araç çağrısı",
    "allow": "izin",
    "deny": "ret",
    "approve": "onay istendi",
    "blocked": "engellendi",
    "taints": "taint etiketi",
    "sources": "içerik kaynağı",
    "targets": "hedef",
}

_ARIA_LABEL = (
    "İçerik kaynağı, ajan, araç çağrısı ve hedef düğümleri; "
    "uzun kesikli kenar çağrının engellendiğini, kısa kesikli mor kenar "
    "kaynaktan çağrıya provenance akışını gösterir."
)

_MARKER_DEFS = "".join(
    f'<marker id="{marker}" viewBox="0 0 10 10" refX="9" refY="5" '
    f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
    f'<path d="M 0 0 L 10 5 L 0 10 z" fill="{color}"/></marker>'
    for marker, color in (
        ("ar-allow", "#137333"), ("ar-deny", "#c5221f"), ("ar-approve", "#b06000"),
        ("ar-taint", _TAINT_COLOR), ("ar-none", _NONE_COLOR),
    )
)


def _node_title(node: GraphNode, session_id: str) -> str:
    """Düğümün tam (kesilmemiş) tooltip metni — ham dizgiler, kaçışsız."""
    if node.kind == "agent":
        return f"ajan — oturum {session_id}" if session_id else "ajan"
    if node.kind == "source":
        lines = [f"içerik kaynağı: {node.label}", f"kaynak: {node.sublabel}"]
        if node.detail:
            lines.append(node.detail)
        return "\n".join(lines)
    if node.kind == "target":
        lines = [f"hedef: {node.label}"]
        if node.sublabel:
            lines.append(f"tür: {node.sublabel}")
        return "\n".join(lines)
    lines = [f"araç: {node.label}"]
    if node.seq is not None:
        lines.append(f"çağrı #{node.seq}")
    lines.append(f"karar: {node.sublabel}")
    if node.rule_id:
        lines.append(f"kural: {node.rule_id}")
    if node.reason:
        lines.append(f"gerekçe: {node.reason}")
    lines.append(f"risk: {node.risk}")
    if node.taints:
        lines.append("taint: " + ", ".join(node.taints))
    if node.detail:
        lines.append(node.detail)
    return "\n".join(lines)


def _edge_svg(edge: GraphEdge, layout: GraphLayout) -> str:
    """Kenarı düz doğru olarak çizir; stil karara göre sınıfla taşınır.

    `sp` (provenance) kenarları taint rengini KISA kesikli taşır: karar
    yollarından (düz) ve engellemeden (uzun kesikli) görsel olarak ayrılır;
    eşleşme türü `<title>` tooltip'inde yaşar.
    """
    source = layout.positions.get(edge.source)
    target = layout.positions.get(edge.target)
    if source is None or target is None:
        return ""  # konumsuz düğüm (savunmacı): kenar çizilmez
    x1, y1 = source.cx + source.width / 2, source.cy
    x2, y2 = target.cx - target.width / 2, target.cy
    style = "taint" if edge.kind in ("taint", "sp") else (edge.decision or "none")
    blocked = " blocked" if edge.blocked else ""
    title = (
        f"<title>{_svg_escape(edge.label)}</title>" if edge.label else ""
    )
    return (
        f'<path class="edge kind-{edge.kind} {style}{blocked}" '
        f'd="M {x1:.1f} {y1:.1f} L {x2:.1f} {y2:.1f}" '
        f'marker-end="url(#{_MARKERS_BY_STYLE[style]})" '
        f'data-from="{_svg_escape(edge.source)}" '
        f'data-to="{_svg_escape(edge.target)}">{title}</path>'
    )


def _agent_svg(node: GraphNode, position: NodePosition) -> str:
    """Ajan düğümü: mavi daire (etiket modelden: "ajan")."""
    cx, cy = position.cx, position.cy
    return (
        f'<circle class="ncirc" cx="{cx:.1f}" cy="{cy:.1f}" r="{AGENT_R:.0f}"/>'
        f'<text class="nlabel" x="{cx:.1f}" y="{cy + 4:.1f}" '
        f'text-anchor="middle">{_svg_escape(node.label)}</text>'
    )


def _source_svg(node: GraphNode, position: NodePosition) -> str:
    """Kaynak düğümü: mor hap; etiketler de kesilir (serbest sözlükten
    gelirler — tam dizgi tooltip'te kalır)."""
    cx, cy = position.cx, position.cy
    left, top = cx - SOURCE_W / 2, cy - SOURCE_H / 2
    return (
        f'<rect class="nbox nsrc" x="{left:.1f}" y="{top:.1f}" '
        f'width="{SOURCE_W:.0f}" height="{SOURCE_H:.0f}" rx="10"/>'
        f'<text class="nlabel" x="{cx:.1f}" y="{cy - 4:.1f}" '
        f'text-anchor="middle">{_svg_escape(_truncate(node.label, _SUB_LIMIT))}</text>'
        f'<text class="nsub" x="{cx:.1f}" y="{cy + 13:.1f}" '
        f'text-anchor="middle">{_svg_escape(_truncate(node.sublabel, _SUB_LIMIT))}</text>'
    )


def _target_svg(node: GraphNode, position: NodePosition) -> str:
    """Hedef düğümü: gri kutu, monospace hedef dizgisi."""
    cx, cy = position.cx, position.cy
    left, top = cx - TARGET_W / 2, cy - TARGET_H / 2
    return (
        f'<rect class="nbox ntgt" x="{left:.1f}" y="{top:.1f}" '
        f'width="{TARGET_W:.0f}" height="{TARGET_H:.0f}" rx="6"/>'
        f'<text class="nlabel nmono" x="{cx:.1f}" y="{cy - 4:.1f}" '
        f'text-anchor="middle">{_svg_escape(_truncate(node.label, _TARGET_LIMIT))}</text>'
        f'<text class="nsub" x="{cx:.1f}" y="{cy + 13:.1f}" '
        f'text-anchor="middle">{_svg_escape(node.sublabel)}</text>'
    )


def _call_svg(node: GraphNode, position: NodePosition) -> str:
    """Çağrı düğümü: kutu + karar şeridi + (varsa) taint işareti."""
    cx, cy = position.cx, position.cy
    left, top = cx - CALL_W / 2, cy - CALL_H / 2
    strip_fill = _DECISION_FILL.get(node.decision or "", _NONE_COLOR)
    taint_dot = (
        f'<circle class="tdot" cx="{left + CALL_W - 12:.1f}" cy="{top + 10:.1f}" r="5"/>'
        if node.taints
        else ""
    )
    return (
        f'<rect class="nbox" x="{left:.1f}" y="{top:.1f}" '
        f'width="{CALL_W:.0f}" height="{CALL_H:.0f}" rx="8"/>'
        f'<rect class="dstrip" x="{left:.1f}" y="{top:.1f}" width="6" '
        f'height="{CALL_H:.0f}" rx="3" fill="{strip_fill}"/>{taint_dot}'
        f'<text class="nlabel" x="{cx:.1f}" y="{cy - 6:.1f}" '
        f'text-anchor="middle">{_svg_escape(_truncate(node.label, _TOOL_LIMIT))}</text>'
        f'<text class="nsub" x="{cx:.1f}" y="{cy + 14:.1f}" '
        f'text-anchor="middle">{_svg_escape(_truncate(node.sublabel, _SUB_LIMIT))}</text>'
    )


_NODE_BUILDERS = {
    "agent": _agent_svg,
    "source": _source_svg,
    "target": _target_svg,
    "call": _call_svg,
}


def _node_svg(node: GraphNode, layout: GraphLayout, session_id: str) -> str:
    """Düğümü türüne göre çizer; ortak grup + native tooltip sarmalar.

    Konumsuz düğüm (savunmacı): hiçbir şey üretilmez. Güvenilmeyen
    dizgiler yalnız alt çizicilerde, `_svg_escape` üzerinden geçer.
    """
    position = layout.positions.get(node.node_id)
    if position is None:
        return ""
    builder = _NODE_BUILDERS.get(node.kind, _call_svg)
    return (
        f'<g class="node kind-{node.kind}" data-id="{_svg_escape(node.node_id)}" '
        f'tabindex="0">{builder(node, position)}'
        f"<title>{_svg_escape(_node_title(node, session_id))}</title></g>"
    )


def _svg_document(model: AttackGraphModel, layout: GraphLayout) -> str:
    """Kenarlar altta, düğümler üstte; boş oturumda ipucu metni."""
    parts = [
        f'<svg viewBox="0 0 {layout.width:.0f} {layout.height:.0f}" '
        f'role="img" aria-label="{_svg_escape(_ARIA_LABEL)}">',
        f"<defs>{_MARKER_DEFS}</defs>",
        "<g class=\"edges\">",
    ]
    parts.extend(_edge_svg(edge, layout) for edge in model.edges)
    parts.append("</g>")
    parts.append('<g class="nodes">')
    parts.extend(_node_svg(node, layout, model.session_id) for node in model.nodes)
    parts.append("</g>")
    if not model.stats["calls"]:
        parts.append(
            f'<text class="empty" x="{SVG_WIDTH / 2:.0f}" '
            f'y="{layout.height - 14:.0f}" text-anchor="middle">'
            f"Bu oturumda araç çağrısı yok</text>"
        )
    parts.append("</svg>")
    return "".join(parts)


def _payload_json(model: AttackGraphModel) -> str:
    r"""İstemci etkileşimi (vurgu + tooltip) için düğüm/kenar verisi gömer.

    Tam (kesilmemiş) etiketler burada taşınır. `<`, `>` ve `&` `\uXXXX`
    gösterimine çevrilir: güvenilmeyen dizgiler `</script>` blok kırılımı ya
    da HTML varlığı üretemez; tooltip yalnız textContent ile kurulur.
    """
    nodes = {
        node.node_id: {
            "kind": node.kind,
            "label": node.label,
            "sublabel": node.sublabel,
            "decision": node.decision,
            "executed": node.executed,
            "rule_id": node.rule_id,
            "reason": node.reason,
            "risk": node.risk,
            "taints": list(node.taints),
            "detail": node.detail,
            "seq": node.seq,
        }
        for node in model.nodes
    }
    edges = [
        {"id": edge.edge_id, "from": edge.source, "to": edge.target, "blocked": edge.blocked}
        for edge in model.edges
    ]
    text = json.dumps({"nodes": nodes, "edges": edges}, ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


# Şablon yuvaları: tek geçişte ikame edilir — yerleştirilen değerler yeniden
# taranmaz, güvenilmeyen dizgi başka bir yuvanın içeriğini çarpıştıramaz.
_TOKEN_RE = re.compile(r"__(TITLE|SESSION|CHAIN_CLASS|CHAIN_TEXT|STATS|SVG|PAYLOAD)__")


def render_attack_graph_html(model: AttackGraphModel, *, title: str = "") -> str:
    """Kendi-kendine-yeten HTML üretir: satır içi CSS + gömülü SVG + vanilla
    JS, harici kaynak yok (güvenlik aracı offline çalışır)."""
    layout = layout_nodes(model.nodes)
    heading = title or f"AgentGate — Saldırı Grafiği {model.session_id or '?'}"
    cards = "".join(
        f'<div class="card"><span class="card-value">{model.stats.get(key, 0)}</span>'
        f'<span class="card-label">{html.escape(_STAT_LABELS[key])}</span></div>'
        for key in _STAT_KEYS
    )
    values = {
        "TITLE": html.escape(heading, quote=True),
        "SESSION": html.escape(model.session_id, quote=True),
        "CHAIN_CLASS": "ok" if model.chain_ok else "broken",
        "CHAIN_TEXT": "zincir sağlam ✓" if model.chain_ok else "ZİNCİR BOZUK ✗",
        "STATS": cards,
        "SVG": _svg_document(model, layout),
        "PAYLOAD": _payload_json(model),
    }
    return _TOKEN_RE.sub(lambda match: values[match.group(1)], _TEMPLATE)


_TEMPLATE = """<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 14px/1.5 -apple-system, "Segoe UI", sans-serif; margin: 0;
         background: #f6f7f9; color: #1c1e21; }
  header { padding: 14px 22px; background: #fff; border-bottom: 1px solid #e2e4e8; }
  h1 { font-size: 17px; margin: 0 0 8px; }
  .meta { display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
          margin-bottom: 10px; }
  .badge { padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }
  .badge.ok { background: #e6f4ea; color: #137333; }
  .badge.broken { background: #fce8e6; color: #c5221f; }
  code { background: #f1f3f4; padding: 2px 6px; border-radius: 4px;
         font-size: 12px; word-break: break-all; }
  .stats { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
  .card { background: #f1f3f4; border-radius: 8px; padding: 6px 12px;
          display: flex; flex-direction: column; min-width: 70px; }
  .card-value { font-size: 18px; font-weight: 700; }
  .card-label { font-size: 11px; opacity: .75; }
  .legend { display: flex; flex-wrap: wrap; gap: 14px; align-items: center;
            font-size: 12px; color: #3c4043; margin-bottom: 10px; }
  .lg { display: inline-flex; align-items: center; gap: 5px; }
  .sw { display: inline-block; width: 14px; height: 14px; border-radius: 4px;
        border: 1.5px solid #5f6368; }
  .sw.src { background: #f3e8fb; border-color: #8e24aa; border-radius: 7px; }
  .sw.agt { background: #e8f0fe; border-color: #1a73e8; border-radius: 50%; }
  .sw.call { background: #fff; border-color: #9aa0a6; border-left: 4px solid #137333; }
  .sw.tgt { background: #f1f3f4; border-color: #5f6368; }
  .ln { display: inline-block; width: 24px; height: 0; border-top: 2.5px solid; }
  .ln.allow { border-color: #137333; }
  .ln.deny { border-color: #c5221f; border-top-style: dashed; }
  .ln.approve { border-color: #b06000; }
  .ln.taint { border-color: #8e24aa; }
  .ln.none { border-color: #9aa0a6; }
  main { padding: 16px 22px; }
  figure { margin: 0; }
  svg { max-width: 100%; height: auto; display: block; background: #fff;
        border: 1px solid #e2e4e8; border-radius: 8px; }
  figcaption { font-size: 12px; color: #5f6368; margin-top: 8px; }
  .edge { fill: none; stroke-width: 1.6; }
  .edge.allow { stroke: #137333; } .edge.deny { stroke: #c5221f; }
  .edge.approve { stroke: #b06000; } .edge.taint { stroke: #8e24aa; }
  .edge.none { stroke: #9aa0a6; }
  .edge.blocked { stroke-dasharray: 7 5; }
  .edge.kind-sp { stroke-dasharray: 3 4; }
  .edge.hi { stroke-width: 3; }
  .edge.dim { opacity: .18; }
  .node { cursor: pointer; outline: none; }
  .node:focus .nbox, .node:focus .ncirc { stroke-width: 2.5; }
  .node.hi .nbox, .node.hi .ncirc { stroke-width: 2.5; }
  .node.dim { opacity: .22; }
  .nbox { fill: #fff; stroke: #9aa0a6; stroke-width: 1.4; }
  .nbox.nsrc { fill: #f3e8fb; stroke: #8e24aa; }
  .nbox.ntgt { fill: #f1f3f4; stroke: #5f6368; }
  .ncirc { fill: #e8f0fe; stroke: #1a73e8; stroke-width: 1.6; }
  .nlabel { font-size: 12px; font-weight: 600; fill: #1c1e21; }
  .kind-source .nlabel { fill: #5b1a73; }
  .nsub { font-size: 11px; fill: #5f6368; }
  .nmono { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 11px; }
  .tdot { fill: #8e24aa; stroke: #fff; stroke-width: 1; }
  .empty { font-size: 13px; fill: #5f6368; }
  #tip { display: none; position: fixed; max-width: 340px; background: #fff;
         border: 1px solid #dadce0; border-radius: 8px; padding: 8px 12px;
         font-size: 12px; line-height: 1.45; box-shadow: 0 2px 8px rgba(0,0,0,.14);
         white-space: pre-line; z-index: 10; pointer-events: none; }
  .hint { padding: 8px 22px; font-size: 12px; color: #5f6368; }
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <div class="meta">
    <span class="badge __CHAIN_CLASS__">__CHAIN_TEXT__</span>
    <code>__SESSION__</code>
  </div>
  <div class="stats">__STATS__</div>
  <div class="legend">
    <span class="lg"><span class="sw src"></span>içerik kaynağı</span>
    <span class="lg"><span class="sw agt"></span>ajan</span>
    <span class="lg"><span class="sw call"></span>araç çağrısı (mor nokta: kirlenmiş oturum)</span>
    <span class="lg"><span class="sw tgt"></span>hedef</span>
    <span class="lg"><span class="ln allow"></span>izin</span>
    <span class="lg"><span class="ln deny"></span>ret (kesikli)</span>
    <span class="lg"><span class="ln approve"></span>onay</span>
    <span class="lg"><span class="ln taint"></span>taint girişi</span>
    <span class="lg"><span class="ln none"></span>karar yok</span>
  </div>
</header>
<main>
<figure>
__SVG__
<figcaption>İçerik kaynağı → ajan → araç çağrısı → hedef akışı; kesikli kenar
çağrının engellendiğini gösterir. Düğüme tıkla: bağlantılı alt graf vurgulanır.</figcaption>
</figure>
</main>
<p class="hint">AgentGate — yerel, offline görünüm; kaynak düğümü tooltipsinde
ilk enjeksiyonun olay sırası yazılıdır.</p>
<div id="tip"></div>
<script>
"use strict";
const DATA = __PAYLOAD__;
const adjacency = new Map();
for (const edge of DATA.edges) {
  if (!adjacency.has(edge.from)) { adjacency.set(edge.from, new Set()); }
  if (!adjacency.has(edge.to)) { adjacency.set(edge.to, new Set()); }
  adjacency.get(edge.from).add(edge.to);
  adjacency.get(edge.to).add(edge.from);
}
const nodeEls = Array.from(document.querySelectorAll(".node"));
const edgeEls = Array.from(document.querySelectorAll(".edge"));
const svg = document.querySelector("svg");
const tip = document.getElementById("tip");
let pinned = null;

function connected(id) {
  const seen = new Set([id]);
  const queue = [id];
  while (queue.length) {
    const current = queue.shift();
    for (const neighbor of adjacency.get(current) || []) {
      if (!seen.has(neighbor)) { seen.add(neighbor); queue.push(neighbor); }
    }
  }
  return seen;
}

function apply(highlight) {
  for (const node of nodeEls) {
    node.classList.toggle("hi", highlight !== null && highlight.has(node.dataset.id));
    node.classList.toggle("dim", highlight !== null && !highlight.has(node.dataset.id));
  }
  for (const edge of edgeEls) {
    const on = highlight !== null && highlight.has(edge.dataset.from)
      && highlight.has(edge.dataset.to);
    edge.classList.toggle("hi", on);
    edge.classList.toggle("dim", highlight !== null && !on);
  }
}

function tipLines(id) {
  const data = DATA.nodes[id];
  if (!data) { return ""; }
  const lines = [data.kind === "call" ? "araç: " + data.label
    : data.kind === "source" ? "içerik kaynağı: " + data.label
    : data.kind === "target" ? "hedef: " + data.label : "ajan"];
  if (data.seq !== null && data.seq !== undefined) { lines.push("çağrı #" + data.seq); }
  if (data.sublabel) { lines.push(data.kind === "call" ? "karar: " + data.sublabel : data.sublabel); }
  if (data.kind === "call" && data.executed !== null && data.executed !== undefined) {
    lines.push(data.executed ? "çağrı araca ulaştı" : "çağrı engellendi");
  }
  if (data.rule_id) { lines.push("kural: " + data.rule_id); }
  if (data.reason) { lines.push("gerekçe: " + data.reason); }
  if (data.taints && data.taints.length) { lines.push("taint: " + data.taints.join(", ")); }
  if (data.detail) { lines.push(data.detail); }
  return lines.join("\\n");
}

function showTip(id, x, y) {
  tip.textContent = tipLines(id);   // yalnız textContent — innerHTML yok
  tip.style.display = "block";
  moveTip(x, y);
}

function moveTip(x, y) {
  const pad = 14;
  const rect = tip.getBoundingClientRect();
  let left = x + pad, top = y + pad;
  if (left + rect.width > window.innerWidth - 8) { left = x - rect.width - pad; }
  if (top + rect.height > window.innerHeight - 8) { top = y - rect.height - pad; }
  tip.style.left = Math.max(8, left) + "px";
  tip.style.top = Math.max(8, top) + "px";
}

for (const node of nodeEls) {
  const id = node.dataset.id;
  node.addEventListener("mouseenter", (event) => {
    if (!pinned) { apply(connected(id)); }
    showTip(id, event.clientX, event.clientY);
  });
  node.addEventListener("mousemove", (event) => { moveTip(event.clientX, event.clientY); });
  node.addEventListener("mouseleave", () => {
    if (!pinned) { apply(null); }
    tip.style.display = "none";
  });
  node.addEventListener("focus", () => { if (!pinned) { apply(connected(id)); } });
  node.addEventListener("blur", () => { if (!pinned) { apply(null); } });
  node.addEventListener("click", (event) => {
    event.stopPropagation();
    if (pinned === id) { pinned = null; apply(null); }
    else { pinned = id; apply(connected(id)); }
  });
}
svg.addEventListener("click", () => { pinned = null; apply(null); });
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") { pinned = null; apply(null); tip.style.display = "none"; }
});
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# CLI: python -m ui.attack_graph <events.jsonl> [--out YOL] [--title BAŞLIK]
# --------------------------------------------------------------------------- #


def main(argv: Sequence[str] | None = None) -> int:
    """Kaydedilmiş oturumu saldırı grafiği HTML'ine çevirir.

    Çıkış kodları replay/timeline ile aynı sözleşme: 0 başarılı, 2 zincir
    bozuk veya yazma hatası (HTML üretilmez — bozuk oturum görüntülenmez).
    """
    parser = argparse.ArgumentParser(prog="agentgate-attack-graph")
    parser.add_argument("events", help="JSONL olay dosyası")
    parser.add_argument(
        "--out",
        default=None,
        help="HTML çıktı yolu (varsayılan: <events>.graph.html)",
    )
    parser.add_argument("--title", default="", help="Sayfa başlığı")
    args = parser.parse_args(sys.argv[1:] if argv is None else list(argv))

    try:
        events = load_events(args.events)
    except (ValueError, OSError) as exc:
        print(f"attack-graph: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.out) if args.out else Path(f"{args.events}.graph.html")
    model = build_attack_graph_model(events)
    try:
        out_path.write_text(
            render_attack_graph_html(model, title=args.title), encoding="utf-8"
        )
    except (OSError, UnicodeEncodeError) as exc:
        # UnicodeEncodeError (ValueError alt sınıfı): argv'den gelen geçersiz
        # UTF-8 baytları ham traceback yerine anlaşılır hataya insin.
        print(f"attack-graph: {exc}", file=sys.stderr)
        return 2
    print(
        f"attack-graph: {out_path}"
        f" ({model.stats['calls']} çağrı, {len(model.nodes)} düğüm,"
        f" {len(model.edges)} kenar, zincir {'sağlam' if model.chain_ok else 'BOZUK'})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
