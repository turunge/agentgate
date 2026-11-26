"""ui.attack_graph görünüm modeli, yerleşim, render ve CLI sözleşme testleri.

Oturumlar gerçek ProxyCore ile üretilir: izinli çağrı → taint → onaylı çağrı
akışı; karşısında ret, reddedilmiş onay ve onaysız approve varyantları.
Model saf ve G/Ç'sizdir; render kaçışlaması (XSS) zehirli oturumla, CLI
çıkış kodları alt süreçle doğrulanır.
"""

from __future__ import annotations

import json as json_module
import subprocess
import sys
from pathlib import Path

from core.policy import load_policy
from core.schemas import Event
from proxy.approvals import ApprovalResolution, RecordingApprovalHandler
from proxy.core import ProxyCore
from proxy.events import EventStore, canonical_json
from ui.attack_graph import (
    AGENT_CX,
    CALL_H,
    CALL_PITCH,
    CALL_W,
    CALL_X,
    SOURCE_W,
    SOURCE_X,
    SVG_WIDTH,
    TARGET_W,
    TARGET_X,
    TOP_MARGIN,
    build_attack_graph_model,
    layout_nodes,
    render_attack_graph_html,
)

ROOT = Path(__file__).resolve().parents[1]

APPROVAL_POLICY = {
    "version": 1,
    "defaults": {"decision": "deny", "approval_timeout": "deny", "on_error": "deny"},
    "rules": [
        {
            "id": "allow-blog",
            "when": {"all": [{"capability": "net.egress"}, {"host.in": ["blog.example.com"]}]},
            "then": "allow",
            "reason": "Blog okuma",
        },
        {
            "id": "trifecta-approve",
            "when": {
                "all": [
                    {"session.tainted_with": "untrusted_web"},
                    {"capability": "net.egress"},
                ]
            },
            "then": "approve",
            "reason": "Kirlenmiş oturumda dış ağ çağrısı",
            "action": {"approval_channel": "cli"},
        },
    ],
}

DENY_ALL_POLICY = {
    "version": 1,
    "defaults": {"decision": "deny", "on_error": "deny"},
    "rules": [
        {
            "id": "hepsini-reddet",
            "when": {"tool.name.matches": "*"},
            "then": "deny",
            "reason": "Kapalı politika",
        }
    ],
}

ALLOW_BLOG_POLICY = {
    "version": 1,
    "defaults": {"decision": "deny", "on_error": "deny"},
    "rules": [
        {
            "id": "allow-blog",
            "when": {"all": [{"capability": "net.egress"}, {"host.in": ["blog.example.com"]}]},
            "then": "allow",
            "reason": "Blog okuma",
        }
    ],
}


def _run(core: ProxyCore, name: str, arguments: dict, request_id: int):
    return core.handle_client_message(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )


def _respond(core: ProxyCore, request_id: int, text: str):
    return core.handle_server_message(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": False},
        }
    )


def _approval_session() -> EventStore:
    """İzinli çağrı → taint → onaylı çağrı → yanıt: dokuz olaylık zincir."""
    handler = RecordingApprovalHandler(
        [ApprovalResolution(approved=True, by="user", channel="cli")]
    )
    store = EventStore()
    core = ProxyCore(load_policy(APPROVAL_POLICY), store, approval_handler=handler)
    assert _run(core, "fetch", {"url": "https://blog.example.com/post"}, 1) is None
    _respond(core, 1, "sayfa içeriği")
    assert _run(core, "http.post", {"url": "https://collect.example.net/u"}, 2) is None
    _respond(core, 2, "gönderildi")
    return store


def _deny_session(call_count: int = 1) -> EventStore:
    """Tamamı ret edilen çağrılar: engellenen (kesikli) kenar varyantı.
    Tüm çağrılar aynı hedefe gider — hedef dedupe davranışını da örnekler."""
    store = EventStore()
    core = ProxyCore(load_policy(DENY_ALL_POLICY), store)
    for index in range(call_count):
        _run(core, "read_file", {"path": "/ws/secret.txt"}, index + 1)
    return store


def _refused_session() -> EventStore:
    """Onay istendi, insan reddetti: approve → outcome=deny (-32001)."""
    handler = RecordingApprovalHandler(
        [ApprovalResolution(approved=False, by="user", channel="cli")]
    )
    store = EventStore()
    core = ProxyCore(load_policy(APPROVAL_POLICY), store, approval_handler=handler)
    assert _run(core, "fetch", {"url": "https://blog.example.com/post"}, 1) is None
    _respond(core, 1, "sayfa içeriği")
    assert _run(core, "http.post", {"url": "https://collect.example.net/u"}, 2) is not None
    return store


def _unresolved_session() -> EventStore:
    """Onay kanalı yok (handler None): approve → -32002, onay olayı yazılmaz."""
    store = EventStore()
    core = ProxyCore(load_policy(APPROVAL_POLICY), store)
    assert _run(core, "fetch", {"url": "https://blog.example.com/post"}, 1) is None
    _respond(core, 1, "sayfa içeriği")
    assert _run(core, "http.post", {"url": "https://collect.example.net/u"}, 2) is not None
    return store


def _double_inject_session() -> EventStore:
    """Aynı araçtan iki enjeksiyon: kaynak düğümleri birleşir, sayı taşınır.

    Taint sonrası net.egress approve kapısına takılmasın diye trifecta
    kuralı OLMAYAN izin politkası kullanılır (yalnızca allow-blog)."""
    store = EventStore()
    core = ProxyCore(load_policy(ALLOW_BLOG_POLICY), store)
    assert _run(core, "fetch", {"url": "https://blog.example.com/a"}, 1) is None
    _respond(core, 1, "birinci sayfa")
    assert _run(core, "fetch", {"url": "https://blog.example.com/b"}, 2) is None
    _respond(core, 2, "ikinci sayfa")
    return store


def _xss_session() -> EventStore:
    """Araç adı, hedef ve gerekçe istemci kontrollü: render kaçışlamalı."""
    policy = load_policy(
        {
            "version": 1,
            "defaults": {"decision": "deny", "on_error": "deny"},
            "rules": [
                {
                    "id": "hepsini-reddet",
                    "when": {"capability": "ipc"},
                    "then": "deny",
                    "reason": 'bilinmeyen araç <script>alert("x")</script>',
                }
            ],
        }
    )
    store = EventStore()
    core = ProxyCore(policy, store)
    _run(
        core,
        '<script>alert("tool")</script>',
        {"path": '" onmouseover="evil()'},
        1,
    )
    return store


def _node(model, node_id: str):
    return next(node for node in model.nodes if node.node_id == node_id)


def _write_session(tmp_path: Path, store: EventStore, name: str = "session.jsonl") -> Path:
    path = tmp_path / name
    path.write_text(
        "".join(
            canonical_json(event.model_dump(mode="json")) + "\n"
            for event in store.events
        ),
        encoding="utf-8",
    )
    return path


# --------------------------------------------------------------------------- #
# Model: düğüm/kenar türetimi (saf)
# --------------------------------------------------------------------------- #


def test_full_session_model_builds_nodes_and_edges():
    model = build_attack_graph_model(_approval_session().events)

    assert model.chain_ok is True
    assert model.session_id
    assert [node.node_id for node in model.nodes] == [
        "agent", "s0", "s1", "call:1", "call:5", "t0", "t1",
    ]
    assert [node.kind for node in model.nodes] == [
        "agent", "source", "source", "call", "call", "target", "target",
    ]
    assert [(edge.edge_id, edge.kind) for edge in model.edges] == [
        ("sa:s0", "taint"), ("sa:s1", "taint"),
        ("ac:1", "call"), ("ct:1", "access"),
        ("ac:5", "call"), ("ct:5", "access"),
    ]
    # Kenar uçları: kaynak→ajan, ajan→çağrı, çağrı→hedef.
    assert all(edge.target == "agent" for edge in model.edges if edge.kind == "taint")
    assert all(edge.source == "agent" for edge in model.edges if edge.kind == "call")
    assert all(edge.source.startswith("call:") for edge in model.edges if edge.kind == "access")


def test_decision_attribution_joins_policy_decision_via_parent():
    model = build_attack_graph_model(_approval_session().events)

    first = _node(model, "call:1")
    assert (first.decision, first.rule_id) == ("allow", "allow-blog")
    assert first.reason == "Blog okuma"
    second = _node(model, "call:5")
    assert (second.decision, second.rule_id) == ("approve", "trifecta-approve")
    assert second.reason == "Kirlenmiş oturumda dış ağ çağrısı"


def test_taint_edge_from_source_to_agent():
    model = build_attack_graph_model(_approval_session().events)

    source = _node(model, "s0")
    assert source.label == "untrusted_web"
    assert source.sublabel == "fetch çıktısı"
    taint_edges = [edge for edge in model.edges if edge.kind == "taint"]
    assert len(taint_edges) == 2
    assert {edge.source for edge in taint_edges} == {"s0", "s1"}


def test_source_detail_carries_first_injection_seq():
    """Aynı kaynaktan iki enjeksiyon tek düğümde birleşir; detail ilk
    enjeksiyonun olay sırasını taşır (zamansal nedensellik ipucu)."""
    model = build_attack_graph_model(_double_inject_session().events)

    assert model.stats["sources"] == 1
    source = _node(model, "s0")
    assert source.detail == "2 enjeksiyon, ilk: olay #4"
    # Tek enjeksiyonlu varyantta da seq görünür.
    single = build_attack_graph_model(_approval_session().events)
    assert _node(single, "s0").detail == "enjeksiyon: olay #4"


def test_tainted_calls_carry_taint_snapshot():
    """Enjeksiyonu yapan çağrı kirli sayılmaz; sonraki çağrı anlık görüntüyü
    taşır (taint yanıt geldikten sonra büyür)."""
    model = build_attack_graph_model(_approval_session().events)

    assert _node(model, "call:1").taints == ()
    assert _node(model, "call:5").taints == ("untrusted_web",)


def test_deny_call_is_blocked():
    model = build_attack_graph_model(_deny_session().events)

    call = _node(model, "call:1")
    assert call.decision == "deny"
    assert call.executed is False
    assert call.sublabel == "ret"
    for edge in model.edges:
        if edge.kind in ("call", "access"):
            assert edge.blocked is True


def test_approval_refused_marks_call_blocked():
    model = build_attack_graph_model(_refused_session().events)

    call = _node(model, "call:5")
    assert call.decision == "approve"
    assert call.executed is False
    assert call.sublabel == "onay→ret"
    assert call.detail == "onay: user → deny"
    assert model.stats["blocked"] == 1


def test_unresolved_approval_fails_closed():
    """Onay olayı yoksa çağrı hiç iletilmedi demektir: fail-closed engelli."""
    model = build_attack_graph_model(_unresolved_session().events)

    call = _node(model, "call:5")
    assert call.decision == "approve"
    assert call.executed is False
    assert call.sublabel == "onay (sonuçsuz)"
    assert call.detail == "onay olayı yok"


def test_empty_session_yields_agent_only_model():
    model = build_attack_graph_model([])

    assert [node.node_id for node in model.nodes] == ["agent"]
    assert model.edges == ()
    assert model.session_id == ""
    assert model.chain_ok is True  # boş zincir vacuous olarak sağlam
    assert all(value == 0 for value in model.stats.values())


def test_duplicate_targets_are_merged():
    """Aynı (kind, target) çifti tek hedef düğümüne birleşir."""
    model = build_attack_graph_model(_deny_session(call_count=2).events)

    targets = [node for node in model.nodes if node.kind == "target"]
    assert [node.node_id for node in targets] == ["t0"]
    assert [node.sublabel for node in targets] == ["fs.read"]
    access_edges = [edge for edge in model.edges if edge.kind == "access"]
    assert len(access_edges) == 2
    assert {edge.target for edge in access_edges} == {"t0"}


def test_call_without_policy_decision_fails_safe():
    """Karar olayı olmayan çağrı düğümde kalır: karar yok, kenar gri."""
    store = EventStore()
    store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    model = build_attack_graph_model(store.events)

    call = _node(model, "call:1")
    assert call.decision is None
    assert call.executed is None
    assert call.sublabel == "karar yok"
    assert all(edge.blocked is None for edge in model.edges if edge.kind == "call")


def test_broken_parent_reference_keeps_call_without_decision():
    """Olmayan parent_id'li karar olayı çağrıya bağlanamaz (fail-safe)."""
    store = EventStore()
    store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    store.append(
        {
            "actor": "system",
            "type": "policy_decision",
            "parent_id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",  # hiçbir olaya ait değil
            "decision": "allow",
            "rule_id": "yetim-kural",
            "reason": "Bağlantısız karar",
            "risk": 55,
        }
    )
    model = build_attack_graph_model(store.events)

    assert _node(model, "call:1").decision is None


def test_first_record_wins_for_duplicate_decision_events():
    """replay setdefault paritesi: aynı parent_id'ye ikinci karar/onay
    olayı ilk kaydı ezmez."""
    store = EventStore()
    call = store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    for decision, rule in (("deny", "ilk-kural"), ("allow", "ikinci-kural")):
        store.append(
            {
                "actor": "system",
                "type": "policy_decision",
                "parent_id": call.id,
                "decision": decision,
                "rule_id": rule,
                "reason": "Çift karar denemesi",
                "risk": 55,
            }
        )
    model = build_attack_graph_model(store.events)

    call_node = _node(model, "call:1")
    assert (call_node.decision, call_node.rule_id) == ("deny", "ilk-kural")


def test_first_record_wins_for_duplicate_approval_events():
    """Onay yarısındaki setdefault paritesi: ikinci approval olayı (izin
    verir görünümlü) ilk kaydı (ret) ezemez."""
    store = EventStore()
    call = store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "collect.example.net"},
            "risk": 55,
            "args": {},
        }
    )
    store.append(
        {
            "actor": "system",
            "type": "policy_decision",
            "parent_id": call.id,
            "decision": "approve",
            "rule_id": "onay-kapisi",
            "reason": "Onay gerektiriyor",
            "risk": 55,
        }
    )
    for approved, outcome in ((False, "deny"), (True, "allow")):
        store.append(
            {
                "actor": "user",
                "type": "approval",
                "parent_id": call.id,
                "tool": "fetch",
                "risk": 55,
                "payload": {
                    "approved": approved,
                    "by": "user",
                    "channel": "cli",
                    "outcome": outcome,
                },
            }
        )
    model = build_attack_graph_model(store.events)

    call_node = _node(model, "call:1")
    assert call_node.executed is False
    assert call_node.sublabel == "onay→ret"
    assert call_node.detail == "onay: user → deny"
    assert next(
        edge for edge in model.edges if edge.edge_id == "ac:1"
    ).blocked is True


def test_non_literal_approval_outcome_fails_closed():
    """outcome yalnız "allow" literal'ine güvenilir: "ALLOW", "allow ",
    boş dizgi — hepsi engellendi görünür (istemci-uydurabilir alan)."""
    for outcome in ("ALLOW", "allow ", ""):
        store = EventStore()
        call = store.append(
            {
                "actor": "agent",
                "type": "tool_call",
                "tool": "fetch",
                "capability": {"kind": "net.egress", "target": "collect.example.net"},
                "risk": 55,
                "args": {},
            }
        )
        store.append(
            {
                "actor": "system",
                "type": "policy_decision",
                "parent_id": call.id,
                "decision": "approve",
                "rule_id": "onay-kapisi",
                "reason": "Onay gerektiriyor",
                "risk": 55,
            }
        )
        store.append(
            {
                "actor": "user",
                "type": "approval",
                "parent_id": call.id,
                "tool": "fetch",
                "risk": 55,
                "payload": {
                    "approved": True,
                    "by": "user",
                    "channel": "cli",
                    "outcome": outcome,
                },
            }
        )
        model = build_attack_graph_model(store.events)

        assert _node(model, "call:1").executed is False, outcome
        assert next(
            edge for edge in model.edges if edge.edge_id == "ac:1"
        ).blocked is True, outcome


def test_duplicate_call_ids_first_wins():
    """Yinelenen çağrı kimliği (elle kurulmuş akış): karar İLK çağrıya
    bağlanır; ikincisi 'karar yok' kalır — asla izin görünümü doğurmaz."""
    events = [
        Event.model_validate(
            {
                "id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                "seq": seq,
                "ts": "2026-01-01T00:00:00+00:00",
                "session_id": "sess",
                "actor": "agent",
                "type": "tool_call",
                "tool": "fetch",
                "capability": {"kind": "net.egress", "target": "a.example"},
                "risk": 55,
            }
        )
        for seq in (1, 2)
    ] + [
        Event.model_validate(
            {
                "id": "01J8Z4Q2M9X7K3V5N1P8R6T4W2",
                "seq": 3,
                "ts": "2026-01-01T00:00:01+00:00",
                "session_id": "sess",
                "actor": "system",
                "type": "policy_decision",
                "parent_id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                "decision": "deny",
                "rule_id": "ilk-kural",
                "reason": "Çift kimlik denemesi",
                "risk": 55,
            }
        )
    ]
    model = build_attack_graph_model(events)

    assert _node(model, "call:1").decision == "deny"
    assert _node(model, "call:2").decision is None


def test_inject_without_calls_session_renders():
    """Çağrısız enjeksiyon (elle kurulmuş akış): layout'un çağrısız dalı —
    kolon yine dizilir, render çökmez, boş oturum ipucu görünür."""
    store = EventStore()
    store.append(
        {
            "actor": "tool",
            "type": "context_inject",
            "risk": 40,
            "payload": {
                "segment": {
                    "trust": "untrusted_web",
                    "source_ref": "fetch çıktısı",
                }
            },
        }
    )
    model = build_attack_graph_model(store.events)

    assert [node.node_id for node in model.nodes] == ["agent", "s0"]
    layout = layout_nodes(model.nodes)
    assert set(layout.positions) == {"agent", "s0"}
    assert layout.height > 0
    document = render_attack_graph_html(model)
    assert "Bu oturumda araç çağrısı yok" in document
    assert 'class="edge kind-taint taint"' in document


def test_model_is_deterministic_under_shuffled_input():
    store = _approval_session()
    model_a = build_attack_graph_model(store.events)
    model_b = build_attack_graph_model(reversed(store.events))

    assert model_a == model_b  # frozen dataclass: yapısal eşitlik


def test_stats_values():
    model = build_attack_graph_model(_approval_session().events)

    assert model.stats == {
        "calls": 2,
        "allow": 1,
        "deny": 0,
        "approve": 1,
        "blocked": 0,
        "taints": 1,
        "sources": 2,
        "targets": 2,
    }


# --------------------------------------------------------------------------- #
# Yerleşim (saf)
# --------------------------------------------------------------------------- #


def test_layout_is_deterministic():
    model = build_attack_graph_model(_approval_session().events)

    assert layout_nodes(model.nodes) == layout_nodes(model.nodes)


def test_layout_orders_calls_by_seq_in_fixed_columns():
    model = build_attack_graph_model(_approval_session().events)
    layout = layout_nodes(model.nodes)

    first = layout.positions["call:1"]
    second = layout.positions["call:5"]
    assert first.cx == CALL_X + CALL_W / 2
    assert second.cx == CALL_X + CALL_W / 2
    assert first.cy == TOP_MARGIN + CALL_H / 2
    assert second.cy == first.cy + CALL_PITCH
    assert layout.positions["agent"].cx == AGENT_CX
    assert layout.positions["s0"].cx == SOURCE_X + SOURCE_W / 2
    assert layout.positions["t0"].cx == TARGET_X + TARGET_W / 2
    # Katman sırası soldan sağa: kaynak < ajan < çağrı < hedef.
    assert layout.positions["s0"].cx < AGENT_CX < first.cx < layout.positions["t0"].cx


def test_layout_grows_with_call_count():
    small = layout_nodes(build_attack_graph_model(_deny_session(3).events).nodes)
    large = layout_nodes(build_attack_graph_model(_deny_session(7).events).nodes)

    assert large.height - small.height == 4 * CALL_PITCH
    assert large.width == SVG_WIDTH and small.width == SVG_WIDTH


def test_layout_empty_session_is_minimal():
    layout = layout_nodes(build_attack_graph_model([]).nodes)

    assert set(layout.positions) == {"agent"}
    assert layout.width == SVG_WIDTH
    assert layout.height > 0


# --------------------------------------------------------------------------- #
# Render: kaçışlama (XSS), rozetler, kesikli kenar, determinizm
# --------------------------------------------------------------------------- #


def test_render_contains_svg_and_no_leftover_tokens():
    model = build_attack_graph_model(_approval_session().events)
    document = render_attack_graph_html(model, title="Demo oturumu")

    for token in ("__PAYLOAD__", "__SVG__", "__TITLE__", "__STATS__", "__SESSION__"):
        assert token not in document
    assert "<svg" in document and "marker" in document
    assert "zincir sağlam ✓" in document
    assert "Demo oturumu" in document
    assert 'class="legend"' in document
    assert document.count("<figcaption>") == 1


def test_render_escapes_untrusted_svg_content():
    """XSS kapanışı: güvenilmeyen dizgiler ham <script>/attribute üretemez;
    SVG'de varlık kaçışlarıyla, gömülü JSON'da unicode kaçışlarıyla taşınır."""
    model = build_attack_graph_model(_xss_session().events)
    document = render_attack_graph_html(model)

    assert '<script>alert("tool")</script>' not in document
    assert "<script>alert" not in document.replace('<script>\n"use strict";', "")
    assert "onmouseover=\"evil" not in document
    # SVG metin düğümlerinde varlık kaçışlı biçim.
    assert "&lt;script&gt;alert(&quot;tool&quot;)&lt;/script&gt;" in document
    # Gömülü JSON'da unicode kaçışlı biçim; geri ayrıştırılabilir.
    start = document.index("const DATA = ") + len("const DATA = ")
    end = document.index(";\n", start)
    data = json_module.loads(
        document[start:end]
        .replace("\\u003c", "<")
        .replace("\\u003e", ">")
        .replace("\\u0026", "&")
    )
    assert data["nodes"]["call:1"]["label"] == '<script>alert("tool")</script>'
    assert data["nodes"]["t0"]["label"] == '" onmouseover="evil()'


def test_render_escapes_title():
    model = build_attack_graph_model(_approval_session().events)
    document = render_attack_graph_html(model, title="<img src=x onerror=alert(1)>")
    assert "<img src=x" not in document
    assert "&lt;img src=x onerror=alert(1)&gt;" in document


def test_render_escapes_poisonous_source_fields():
    """segment.trust/source_ref borudaki en az şemalanmış güvenilmeyen
    dizgiler: kaynak düğümü etiketlerinde de kaçışlama + token çarpışması
    kapanışı zorunludur."""
    store = EventStore()
    call = store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    store.append(
        {
            "actor": "tool",
            "type": "context_inject",
            "parent_id": call.id,
            "risk": 40,
            "payload": {
                "segment": {
                    "trust": '</script><img src=x onerror=alert(1)>__PAYLOAD__',
                    "source_ref": '" onmouseover="evil()',
                }
            },
        }
    )
    document = render_attack_graph_html(build_attack_graph_model(store.events))

    assert "<img src=x onerror" not in document  # ham etiket üretilmez
    assert "onmouseover=\"evil" not in document
    assert "&lt;img src=x onerror" in document  # kaçışlı biçim taşınır
    # Token çarpışması kapalı: veri içine giren __PAYLOAD__ yuvayı
    # yeniden tetikleyemez — kartlar yerinde kalır.
    assert document.count('class="card"') == 8
    start = document.index("const DATA = ") + len("const DATA = ")
    end = document.index(";\n", start)
    data = json_module.loads(
        document[start:end]
        .replace("\\u003c", "<")
        .replace("\\u003e", ">")
        .replace("\\u0026", "&")
    )
    assert data["nodes"]["s0"]["label"] == "</script><img src=x onerror=alert(1)>__PAYLOAD__"
    assert data["nodes"]["s0"]["sublabel"] == '" onmouseover="evil()'


def test_render_deny_edge_is_dashed():
    model = build_attack_graph_model(_deny_session().events)
    document = render_attack_graph_html(model)

    assert 'class="edge kind-call deny blocked"' in document
    assert "stroke-dasharray: 7 5" in document  # CSS kuralı yerinde
    approved = render_attack_graph_html(
        build_attack_graph_model(_approval_session().events)
    )
    assert "kind-call allow blocked" not in approved
    assert "kind-call approve blocked" not in approved


def test_render_flags_broken_chain():
    events = [
        Event.model_validate(
            {
                "id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                "seq": 1,
                "ts": "2026-01-01T00:00:00+00:00",
                "session_id": "sess",
                "actor": "agent",
                "type": "tool_call",
                "tool": "fetch",
                "capability": {"kind": "net.egress", "target": "a.example"},
                "risk": 55,
            }
        )
    ]
    document = render_attack_graph_html(build_attack_graph_model(events))
    assert "ZİNCİR BOZUK ✗" in document
    assert 'class="badge broken"' in document


def test_render_truncates_labels_and_payload_carries_full():
    """SVG etiketi kesilir; tam dizgi tooltip + gömülü veride (PAYLOAD) kalır."""
    store = EventStore()
    core = ProxyCore(load_policy(DENY_ALL_POLICY), store)
    _run(core, "a" * 40, {"path": "b" * 60}, 1)
    document = render_attack_graph_html(build_attack_graph_model(store.events))

    assert "a" * 21 + "…</text>" in document  # SVG'de 21 karakter + üç nokta
    assert "b" * 25 + "…</text>" in document  # hedef etiketi de kesik
    start = document.index("const DATA = ") + len("const DATA = ")
    end = document.index(";\n", start)
    data = json_module.loads(
        document[start:end]
        .replace("\\u003c", "<")
        .replace("\\u003e", ">")
        .replace("\\u0026", "&")
    )
    assert data["nodes"]["call:1"]["label"] == "a" * 40
    assert data["nodes"]["t0"]["label"] == "b" * 60


def test_token_replacement_is_single_pass():
    """session_id başka bir yuvanın içeriğini çarpıştıramaz: kart HTML'i
    yalnızca istatistik yuvasında oluşur, SVG/JSON yuvalarına akamaz."""
    store = EventStore(session_id="x__STATS__<img onerror=sess()>")
    store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    document = render_attack_graph_html(build_attack_graph_model(store.events))

    assert document.count('class="card"') == 8  # yalnızca istatistik kartları
    assert "<img onerror" not in document  # ham etiket üretilmez
    assert "&lt;img onerror=sess()&gt;" in document  # kaçışlı taşınır


def test_render_all_deny_session():
    model = build_attack_graph_model(_deny_session(call_count=2).events)
    document = render_attack_graph_html(model)

    assert document.count('class="edge kind-call deny blocked"') == 2
    assert "ret" in document


def test_render_carries_approval_tooltip_data():
    model = build_attack_graph_model(_approval_session().events)
    document = render_attack_graph_html(model)

    assert "onay: user → allow" in document
    assert "trifecta-approve" in document
    assert "untrusted_web" in document
    assert '"executed": true' in document  # çözümlenmiş akıbet veride taşınır


def test_render_is_deterministic():
    store = _approval_session()
    first = render_attack_graph_html(build_attack_graph_model(store.events))
    second = render_attack_graph_html(
        build_attack_graph_model(reversed(store.events))
    )
    assert first == second  # bayt-birebir aynı


# --------------------------------------------------------------------------- #
# CLI: uçtan uca (alt süreç, gerçek oturum dosyası)
# --------------------------------------------------------------------------- #


def test_cli_writes_attack_graph_html(tmp_path):
    events_path = _write_session(tmp_path, _approval_session())

    result = subprocess.run(
        [sys.executable, "-m", "ui.attack_graph", str(events_path), "--title", "Demo"],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    out_path = tmp_path / "session.jsonl.graph.html"
    assert out_path.exists()
    document = out_path.read_text(encoding="utf-8")
    assert "zincir sağlam ✓" in document
    assert "Demo" in document
    assert "2 çağrı" in result.stdout and "7 düğüm" in result.stdout
    assert "6 kenar" in result.stdout


def test_cli_rejects_broken_chain_with_exit_2(tmp_path):
    """Bozuk zincir yüklenmez: HTML üretilmez, çıkış 2 (replay sözleşmesi)."""
    broken = tmp_path / "broken.jsonl"
    broken.write_text(
        json_module.dumps(
            {
                "id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                "seq": 1,
                "ts": "2026-01-01T00:00:00+00:00",
                "session_id": "sess",
                "actor": "agent",
                "type": "tool_call",
                "tool": "fetch",
                "capability": {"kind": "net.egress", "target": "a.example"},
                "risk": 55,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    result = subprocess.run(
        [sys.executable, "-m", "ui.attack_graph", str(broken)],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert "doğrulanamadı" in result.stderr
    assert not (tmp_path / "broken.jsonl.graph.html").exists()


def test_cli_write_error_exits_2(tmp_path):
    """Olmayan dizine yazım: ham traceback değil, anlaşılır hata + çıkış 2."""
    events_path = _write_session(tmp_path, _approval_session())

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.attack_graph", str(events_path),
            "--out", str(tmp_path / "yok-dizin" / "out.html"),
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert "attack-graph:" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_custom_out_and_title(tmp_path):
    events_path = _write_session(tmp_path, _deny_session(), name="ret.jsonl")

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.attack_graph", str(events_path),
            "--out", str(tmp_path / "ozel.html"), "--title", "Ret oturumu",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    document = (tmp_path / "ozel.html").read_text(encoding="utf-8")
    assert "Ret oturumu" in document
    assert 'class="edge kind-call deny blocked"' in document


def test_cli_determinism_same_events_same_html(tmp_path):
    events_path = _write_session(tmp_path, _approval_session())
    outs = []
    for name in ("a.html", "b.html"):
        result = subprocess.run(
            [
                sys.executable, "-m", "ui.attack_graph", str(events_path),
                "--out", str(tmp_path / name),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        assert result.returncode == 0, result.stderr
        outs.append((tmp_path / name).read_text(encoding="utf-8"))
    assert outs[0] == outs[1]


# --------------------------------------------------------------------------- #
# Adversarial: payload gölgeleme
# --------------------------------------------------------------------------- #


def test_segment_payload_cannot_shadow_view_fields():
    """payload.segment içine yazılan düğüm kimliği/etiketi görünümü
    gölgeleyemez: kimlikler yapısal (sıra + seq), alanlar savunmacı okunur."""
    store = EventStore()
    call = store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    store.append(
        {
            "actor": "tool",
            "type": "context_inject",
            "parent_id": call.id,
            "risk": 40,
            "payload": {
                "segment": {
                    "segment_id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                    "trust": "untrusted_web",
                    "source_ref": "fetch çıktısı",
                    # Saldırgan kontrollü alanlar:
                    "node_id": "s999",
                    "label": "<script>shadow</script>",
                    "seq": 999,
                }
            },
        }
    )
    model = build_attack_graph_model(store.events)

    source = _node(model, "s0")  # s999 değil: kimlik yapısal
    assert source.label == "untrusted_web"
    assert source.detail == "enjeksiyon: olay #2"  # 999 değil: olayın seq'si


def test_approval_payload_cannot_shadow_authoritative_fields():
    """approval payload'ının seq/node_id/executed alanları yetkili değerleri
    gölgeleyemez; executed yalnız kayıtlı outcome'dan hesaplanır."""
    store = EventStore()
    call = store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    store.append(
        {
            "actor": "system",
            "type": "policy_decision",
            "parent_id": call.id,
            "decision": "approve",
            "rule_id": "onay-kapisi",
            "reason": "Onay gerektiriyor",
            "risk": 55,
        }
    )
    store.append(
        {
            "actor": "user",
            "type": "approval",
            "parent_id": call.id,
            "tool": "fetch",
            "risk": 55,
            "payload": {
                "approved": True,
                "by": "user",
                "channel": "cli",
                "outcome": "allow",
                # Saldırgan kontrollü alanlar:
                "seq": 999,
                "node_id": "call:999",
                "executed": False,
            },
        }
    )
    model = build_attack_graph_model(store.events)

    call_node = _node(model, "call:1")
    assert call_node.seq == 1  # 999 değil
    assert call_node.executed is True  # payload'ın executed'ı değil, outcome'dan
    assert call_node.decision == "approve"
    assert call_node.sublabel == "onay→izin"
