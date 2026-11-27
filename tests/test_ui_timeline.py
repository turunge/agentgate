"""ui.timeline görünüm modeli sözleşme testleri (saf, G/Ç'siz).

Oturumlar gerçek ProxyCore ile üretilir: onay akıllı zincir (tool_call →
policy_decision → approval → tool_result → context_inject) model
tarafından doğru eşlenmeli.
"""

from __future__ import annotations

from datetime import datetime, timezone

from core.policy import load_policy
from core.schemas import Event
from proxy.approvals import ApprovalResolution, RecordingApprovalHandler
from proxy.core import ProxyCore
from proxy.events import EventStore
from ui.timeline import build_timeline_model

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


def _approval_session() -> EventStore:
    """İzinli çağrı → taint → onaylı çağrı → yanıt: dokuz olaylık zincir."""
    handler = RecordingApprovalHandler(
        [ApprovalResolution(approved=True, by="user", channel="cli")]
    )
    store = EventStore()
    core = ProxyCore(load_policy(APPROVAL_POLICY), store, approval_handler=handler)

    def call(name: str, arguments: dict, request_id: int):
        return core.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )

    def respond(request_id: int, text: str):
        return core.handle_server_message(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"content": [{"type": "text", "text": text}], "isError": False},
            }
        )

    call("fetch", {"url": "https://blog.example.com/post"}, 1)
    respond(1, "sayfa içeriği")
    assert call("http.post", {"url": "https://collect.example.net/u"}, 2) is None
    respond(2, "gönderildi")
    return store


def test_full_session_model_links_the_chain():
    model = build_timeline_model(_approval_session().events)

    assert model.chain_ok is True
    assert model.session_id  # oturum kimliği taşınır
    assert [row.seq for row in model.rows] == list(range(1, 10))
    assert [row.type for row in model.rows] == [
        "tool_call", "policy_decision", "tool_result", "context_inject",
        "tool_call", "policy_decision", "approval", "tool_result", "context_inject",
    ]

    # Onay olayı kendi tool_call'ına bağlanır (seq 5).
    approval_row = model.rows[6]
    assert approval_row.parent_seq == 5
    assert approval_row.decision is None  # approval olayı karar rozeti taşımaz

    # İkinci tool_result da aynı çağrıya bağlanır.
    assert model.rows[7].parent_seq == 5

    # Rozetler: izinli çağrı allow, onaylı çağrı approve.
    assert (model.rows[1].decision, model.rows[1].rule_id) == ("allow", "allow-blog")
    assert (model.rows[5].decision, model.rows[5].rule_id) == ("approve", "trifecta-approve")


def test_stats_and_approval_views():
    model = build_timeline_model(_approval_session().events)

    assert model.stats == {
        "events": 9,
        "calls": 2,
        "allow": 1,
        "deny": 0,
        "approve": 1,
        "approvals": 1,
        "taints": 1,  # yalnızca untrusted_web
    }
    assert len(model.approvals) == 1
    view = model.approvals[0]
    assert view["seq"] == 7
    assert view["parent_seq"] == 5
    assert view["tool"] == "http.post"
    assert view["approved"] is True
    assert view["by"] == "user"
    assert view["outcome"] == "allow"


def test_summaries_carry_type_details():
    model = build_timeline_model(_approval_session().events)

    assert model.rows[0].summary == "çağrı: net.egress blog.example.com"
    assert "Blog okuma" in model.rows[1].summary
    assert model.rows[6].summary == "onay (user): allow"
    assert model.rows[7].summary.startswith("yanıt: ")
    assert "untrusted_web" in model.rows[3].summary


def test_broken_chain_flags_model():
    """Elle kurulmuş (hash'siz) olaylar zincir doğrulamasında düşer."""
    events = [
        Event.model_validate(
            {
                "id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                "seq": 1,
                "ts": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "session_id": "sess",
                "actor": "agent",
                "type": "tool_call",
                "tool": "fetch",
                "capability": {"kind": "net.egress", "target": "a.example"},
                "risk": 55,
            }
        )
    ]
    model = build_timeline_model(events)
    assert model.chain_ok is False
    assert len(model.rows) == 1  # satır yine üretilir; bayrak görünür


def test_empty_session_yields_empty_model():
    model = build_timeline_model([])
    assert model.session_id == ""
    assert model.rows == ()
    assert model.approvals == ()
    assert model.stats["events"] == 0
    assert model.chain_ok is True  # boş zincir vacuous olarak sağlam


def test_rows_are_sorted_by_seq_regardless_of_input_order():
    store = _approval_session()
    shuffled = list(reversed(store.events))
    assert [row.seq for row in build_timeline_model(shuffled).rows] == list(range(1, 10))


# --------------------------------------------------------------------------- #
# Render: kaçışlama (XSS), rozetler, bütünlük göstergesi
# --------------------------------------------------------------------------- #

from ui.timeline import render_timeline_html


def _xss_session() -> list[Event]:
    """Araç adı ve gerekçe istemci kontrollü: render kaçışlamalı."""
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
    core.handle_client_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": '<script>alert("tool")</script>',
                "arguments": {"path": '" onmouseover="evil()'},
            },
        }
    )
    return store.events


def test_render_contains_payload_badges_and_no_leftover_tokens():
    model = build_timeline_model(_approval_session().events)
    document = render_timeline_html(model, title="Demo oturumu")

    assert "__PAYLOAD__" not in document
    assert "__TITLE__" not in document and "__STATS__" not in document
    assert "zincir sağlam ✓" in document
    assert "Demo oturumu" in document
    # Veri gömülü: kural ve özet JSON içinde taşınır.
    assert "trifecta-approve" in document
    assert "onay (user): allow" in document
    # Karar rozeti stilleri yerinde.
    assert "b-allow" in document and "b-deny" in document and "b-approve" in document


def test_render_escapes_untrusted_content():
    """XSS kapanışı: güvenilmeyen dizgiler ham <script> üretemez; gömülü
    JSON'da unicode kaçışlarıyla taşınır, DOM textContent ile kurulur."""
    model = build_timeline_model(_xss_session())
    document = render_timeline_html(model)

    assert '<script>alert("tool")</script>' not in document
    assert "<script>alert" not in document.replace("<script>\n\"use strict\";", "")
    assert "\\u003cscript\\u003ealert" in document  # kaçışlı gömülü biçim
    # Kaçışlanan karakterler veri dizgesinde kalır: JSON ayrıştırılabilir.
    import json as json_module

    start = document.index("const DATA = ") + len("const DATA = ")
    end = document.index(";\n", start)
    data = json_module.loads(
        document[start:end].replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&")
    )
    assert data["rows"][0]["tool"] == '<script>alert("tool")</script>'


def test_render_escapes_title():
    model = build_timeline_model(_approval_session().events)
    document = render_timeline_html(model, title="<img src=x onerror=alert(1)>")
    assert "<img src=x" not in document
    assert "&lt;img src=x onerror=alert(1)&gt;" in document


def test_render_flags_broken_chain():
    events = [
        Event.model_validate(
            {
                "id": "01J8Z4Q2M9X7K3V5N1P8R6T4W1",
                "seq": 1,
                "ts": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "session_id": "sess",
                "actor": "agent",
                "type": "tool_call",
                "tool": "fetch",
                "capability": {"kind": "net.egress", "target": "a.example"},
                "risk": 55,
            }
        )
    ]
    document = render_timeline_html(build_timeline_model(events))
    assert "ZİNCİR BOZUK ✗" in document
    assert 'class="badge broken"' in document


# --------------------------------------------------------------------------- #
# CLI: uçtan uca (alt süreç, gerçek oturum dosyası)
# --------------------------------------------------------------------------- #


def test_cli_writes_timeline_html(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    from proxy.events import canonical_json

    root = Path(__file__).resolve().parents[1]
    events_path = tmp_path / "session.jsonl"
    store = _approval_session()
    events_path.write_text(
        "".join(
            canonical_json(event.model_dump(mode="json")) + "\n"
            for event in store.events
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.timeline", str(events_path),
            "--title", "Demo oturumu",
        ],
        cwd=root, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    out_path = tmp_path / "session.jsonl.timeline.html"
    assert out_path.exists()
    document = out_path.read_text(encoding="utf-8")
    assert "zincir sağlam ✓" in document
    assert "Demo oturumu" in document
    assert "9 olay" in result.stdout


def test_cli_rejects_broken_chain_with_exit_2(tmp_path):
    """Bozuk zincir yüklenmez: HTML üretilmez, çıkış 2 (replay sözleşmesi)."""
    import json as json_module
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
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
        [sys.executable, "-m", "ui.timeline", str(broken)],
        cwd=root, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert "doğrulanamadı" in result.stderr
    assert not (tmp_path / "broken.jsonl.timeline.html").exists()


# --------------------------------------------------------------------------- #
# Denetim düzeltmeleri: gölgeleme, token çarpışması, yazma hatası
# --------------------------------------------------------------------------- #


def test_approval_view_cannot_be_shadowed_by_payload():
    """Payload'ın seq/parent_seq/tool anahtarları görünümün yetkili
    alanlarını gölgeleyemez (şema yalnız payload.approved zorunlu tutar)."""
    store = EventStore()
    call_event = store.append(
        {
            "actor": "agent",
            "type": "tool_call",
            "tool": "fetch",
            "capability": {"kind": "net.egress", "target": "a.example"},
            "risk": 55,
            "args": {},
        }
    )
    approval = store.append(
        {
            "actor": "user",
            "type": "approval",
            "parent_id": call_event.id,
            "tool": "fetch",
            "risk": 55,
            "payload": {
                "approved": True,
                "by": "user",
                "channel": "cli",
                "outcome": "allow",
                # Saldırgan kontrollü payload alanları:
                "seq": 999,
                "parent_seq": 999,
                "tool": "<script>shadow</script>",
            },
        }
    )
    view = build_timeline_model(store.events).approvals[0]
    assert view["seq"] == approval.seq  # 999 değil
    assert view["parent_seq"] == call_event.seq
    assert view["tool"] == "fetch"
    assert view["approved"] is True  # meşru payload alanları taşınır


def test_token_replacement_is_single_pass():
    """session_id başka bir yuvanın içeriğini çarpıştıramaz: kart HTML'i
    yalnızca istatistik yuvasında oluşur, kod yuvasına akamaz."""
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
    document = render_timeline_html(build_timeline_model(store.events))

    assert document.count('class="card"') == 7  # yalnızca istatistik kartları
    assert "&lt;img onerror=sess()&gt;" in document  # session_id kaçışlı taşınır
    assert "<img onerror" not in document  # ham etiket üretilmez


def test_cli_write_error_exits_2(tmp_path):
    """Olmayan dizine yazım: ham traceback değil, anlaşılır hata + çıkış 2."""
    import json as json_module
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    events_path = tmp_path / "session.jsonl"
    events_path.write_text(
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
                "hash": None,
                "prev_hash": None,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Hash'siz olay zinciri doğrulamada düşer -> 2. Doğrulanmış dosya için
    # gerçek oturum kullanıp yazma hatasını ayrıca tetikleyelim:
    from proxy.events import canonical_json

    valid = tmp_path / "valid.jsonl"
    store = _approval_session()
    valid.write_text(
        "".join(canonical_json(e.model_dump(mode="json")) + "\n" for e in store.events),
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.timeline", str(valid),
            "--out", str(tmp_path / "yok-dizin" / "out.html"),
        ],
        cwd=root, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert "timeline:" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_invalid_unicode_title_exits_2(tmp_path):
    """Geçersiz UTF-8 başlık (argv surrogate): ham traceback yerine
    anlaşılır hata + çıkış 2 — attack_graph ile aynı kapanış."""
    import subprocess
    import sys
    from pathlib import Path

    from proxy.events import canonical_json

    root = Path(__file__).resolve().parents[1]
    events_path = tmp_path / "session.jsonl"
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
    events_path.write_text(
        "".join(
            canonical_json(event.model_dump(mode="json")) + "\n"
            for event in store.events
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.timeline", str(events_path),
            # Yalız sürroget: fsencode → geçersiz UTF-8 bayt, write_text patlar
            "--title", "\udcff bozuk başlık",
        ],
        cwd=root, capture_output=True, text=True, errors="surrogateescape",
        timeout=60,
    )
    assert result.returncode == 2
    assert "timeline:" in result.stderr
    assert "Traceback" not in result.stderr
