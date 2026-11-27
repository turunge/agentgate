r"""Kaydedilmiş oturumdan Session Timeline görünüm modeli üretir ve
kendi-kendine-yeten statik HTML render eder.

Katman kuralı: `ui/` salt görüntüleyicidir — core şemalarını (Event) ve
proxy.events'in zincir doğrulayıcısını kullanır; politika, sensör veya
karar mantığı içermez. Güvenilmeyen dizgiler (araç adı, hedef, gerekçe)
modele HAM gelir; kaçışlamayı iki katman uygular: gömülü JSON'da `<`, `>`
ve `&` `\uXXXX` gösterimine çevrilir (`</script>` kırılımı kapalı), DOM
yine textContent ile kurulur (innerHTML kullanılmaz) — XSS yüzeyi yok.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from core.schemas import Event
from proxy.events import load_events, verify_chain


@dataclass(frozen=True)
class TimelineRow:
    """Timeline'daki tek satır: olay + tıklanabilir zincir eşlemesi."""

    seq: int
    ts: datetime
    type: str
    actor: str
    tool: str | None
    decision: str | None
    rule_id: str | None
    risk: int
    summary: str
    parent_seq: int | None


@dataclass(frozen=True)
class TimelineModel:
    """Render edilecek görünüm modeli (saf veri)."""

    session_id: str
    chain_ok: bool
    rows: tuple[TimelineRow, ...]
    stats: dict[str, int]
    approvals: tuple[dict[str, Any], ...]


def _summary(event: Event) -> str:
    """Olay türüne göre tek satırlık Türkçe özet (ham dizgiler, kaçışsız)."""
    if event.type == "tool_call" and event.capability is not None:
        return f"çağrı: {event.capability.kind} {event.capability.target}"
    if event.type == "policy_decision":
        return event.reason or "politika kararı"
    if event.type == "approval":
        payload = event.payload or {}
        return f"onay ({payload.get('by', '?')}): {payload.get('outcome', '?')}"
    if event.type == "tool_result":
        length = (event.payload or {}).get("length", "?")
        return f"yanıt: {length} karakter"
    if event.type == "context_inject":
        segment = (event.payload or {}).get("segment") or {}
        return f"taint: {segment.get('trust', '?')} ({segment.get('length', '?')} karakter)"
    return str(event.type)


def _rows_and_links(
    ordered: Sequence[Event],
) -> tuple[dict[int, TimelineRow], dict[str, int]]:
    """Satırları ve id → seq eşlemesini kurar (parent'lar geriye bakar)."""
    rows_by_seq: dict[int, TimelineRow] = {}
    seq_by_id: dict[str, int] = {}
    for event in ordered:
        parent_seq = seq_by_id.get(event.parent_id) if event.parent_id else None
        rows_by_seq[event.seq] = TimelineRow(
            seq=event.seq,
            ts=event.ts,
            type=event.type,
            actor=event.actor,
            tool=event.tool,
            decision=event.decision,
            rule_id=event.rule_id,
            risk=event.risk,
            summary=_summary(event),
            parent_seq=parent_seq,
        )
        seq_by_id[event.id] = event.seq
    return rows_by_seq, seq_by_id


# Onay görünümünde payload'ın gölgeleyemeyeceği yetkili alanlar.
_APPROVAL_VIEW_RESERVED = ("seq", "parent_seq", "tool")


def _stats_and_approvals(
    ordered: Sequence[Event], seq_by_id: dict[str, int]
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """İstatistikleri ve onay görünümlerini toplar.

    Onay görünümünde `seq`/`parent_seq`/`tool` güvenilir değerlerdir:
    payload'ın aynı adlı anahtarları (şema yalnız `payload.approved`
    zorunlu tutar, gerisi serbest) bu alanları gölgeleyemez — payload
    süzülerek açılır, yetkili değerler sonda yazılır.
    """
    stats: dict[str, int] = {
        "events": 0,
        "calls": 0,
        "allow": 0,
        "deny": 0,
        "approve": 0,
        "approvals": 0,
        "taints": 0,
    }
    taint_labels: set[str] = set()
    approvals: list[dict[str, Any]] = []
    for event in ordered:
        stats["events"] += 1
        if event.type == "tool_call":
            stats["calls"] += 1
        if event.decision in ("allow", "deny", "approve"):
            stats[event.decision] += 1
        if event.type == "context_inject":
            trust = ((event.payload or {}).get("segment") or {}).get("trust")
            if isinstance(trust, str):
                taint_labels.add(trust)
        if event.type == "approval":
            stats["approvals"] += 1
            view = {
                key: value
                for key, value in (event.payload or {}).items()
                if key not in _APPROVAL_VIEW_RESERVED
            }
            view.update(
                {
                    "seq": event.seq,
                    "parent_seq": seq_by_id.get(event.parent_id)
                    if event.parent_id
                    else None,
                    "tool": event.tool,
                }
            )
            approvals.append(view)
    stats["taints"] = len(taint_labels)
    return stats, approvals


def build_timeline_model(events: Sequence[Event]) -> TimelineModel:
    """Olayları seq sırasıyla görünüm modeline indirger.

    Zincir bütünlüğü SIRALI akış üzerinden yeniden doğrulanır
    (`chain_ok`): CLI bozuk zinciri zaten yükleyip çıkış 2 verir;
    buradaki bayrak gömülü veri için ikinci savunmadır. `parent_id →
    parent_seq` eşlemesi tıklanabilir zinciri (tool_call →
    policy_decision → approval → tool_result → context_inject) hazırlar;
    sonraki bir olaya işaret eden bozuk parent_id, zincir bağlantısı
    olmaksızın satırda kalır (fail-safe).
    """
    ordered = sorted(events, key=lambda event: event.seq)
    rows_by_seq, seq_by_id = _rows_and_links(ordered)
    stats, approvals = _stats_and_approvals(ordered, seq_by_id)
    return TimelineModel(
        session_id=ordered[0].session_id if ordered else "",
        chain_ok=verify_chain(list(ordered)),
        rows=tuple(rows_by_seq[seq] for seq in sorted(rows_by_seq)),
        stats=stats,
        approvals=tuple(approvals),
    )


# --------------------------------------------------------------------------- #
# Statik HTML render (Faz 5a / V3 timeline teslimatı)
# --------------------------------------------------------------------------- #

# İstatistik kartlarının sabit sırası ve Türkçe etiketleri.
_STAT_KEYS: tuple[str, ...] = (
    "events", "calls", "allow", "deny", "approve", "approvals", "taints",
)
_STAT_LABELS: dict[str, str] = {
    "events": "olay",
    "calls": "araç çağrısı",
    "allow": "izin",
    "deny": "ret",
    "approve": "onay istendi",
    "approvals": "insan onayı",
    "taints": "taint etiketi",
}


def _payload_json(model: TimelineModel) -> str:
    r"""Satırları gömülebilir JSON'a çevirir.

    Yalnızca istemcinin kurduğu satırlar gömülür: başlık, istatistikler
    ve zincir rozeti sunucu tarafında işlenmiştir; onaylar tabloda satır
    olarak görünür — ölü veri sayfaya taşınmaz. `<`, `>` ve `&` `\uXXXX`
    gösterimine çevrilir: güvenilmeyen dizgiler `</script>` blok kırılımı
    ya da HTML varlığı üretemez. Karakterler JSON dizgesi içinde
    kaldığından bu dönüşüm veriyi bozmaz.
    """
    rows = [
        {
            "seq": row.seq,
            "ts": row.ts.isoformat(),
            "type": row.type,
            "actor": row.actor,
            "tool": row.tool,
            "decision": row.decision,
            "rule_id": row.rule_id,
            "risk": row.risk,
            "summary": row.summary,
            "parent_seq": row.parent_seq,
        }
        for row in model.rows
    ]
    text = json.dumps({"rows": rows}, ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


# Şablon yuvaları: tek geçişte ikame edilir — yerleştirilen değerler
# yeniden taranmaz, güvenilmeyen dizgi (ör. session_id) başka bir yuvanın
# içeriğini çarpıştıramaz.
_TOKEN_RE = re.compile(r"__(TITLE|SESSION|CHAIN_CLASS|CHAIN_TEXT|STATS|PAYLOAD)__")


def render_timeline_html(model: TimelineModel, *, title: str = "") -> str:
    """Kendi-kendine-yeten HTML üretir: satır içi CSS + vanilla JS, harici
    kaynak yok (güvenlik aracı offline çalışır). Dinamik dizgiler
    html.escape ile kaçışlanır; satırlar istemcide textContent ile kurulur."""
    heading = title or f"AgentGate — Oturum {model.session_id or '?'}"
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
  .filters { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip { border: 1px solid #dadce0; background: #fff; border-radius: 14px;
          padding: 2px 10px; font-size: 12px; cursor: pointer; }
  .chip.on { background: #1a73e8; border-color: #1a73e8; color: #fff; }
  table { border-collapse: collapse; width: 100%; background: #fff; }
  th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #eef0f2;
           font-size: 13px; vertical-align: top; }
  th { position: sticky; top: 0; background: #fff; border-bottom: 2px solid #dadce0;
       font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
  tr.chain > td { background: #fff8e1; }
  tr.type-context_inject td:first-child { box-shadow: inset 3px 0 #8e24aa; }
  tr.type-approval td:first-child { box-shadow: inset 3px 0 #f9ab00; }
  td.seq { color: #9aa0a6; font-variant-numeric: tabular-nums; }
  .b { display: inline-block; padding: 1px 8px; border-radius: 10px;
       font-size: 11px; font-weight: 700; }
  .b-allow { background: #e6f4ea; color: #137333; }
  .b-deny { background: #fce8e6; color: #c5221f; }
  .b-approve { background: #fef7e0; color: #b06000; }
  .b-none { background: #f1f3f4; color: #5f6368; }
  td.tool code { word-break: break-all; }
  td.summary { color: #3c4043; }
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
  <div class="filters" id="filters"></div>
</header>
<main>
<table>
  <thead><tr>
    <th>#</th><th>saat</th><th>tür</th><th>aktör</th><th>araç</th>
    <th>karar</th><th>kural</th><th>risk</th><th>özet</th>
  </tr></thead>
  <tbody id="rows"></tbody>
</table>
</main>
<p class="hint">Satıra tıkla: nedensellik zinciri (tool_call → karar →
onay → yanıt → taint) vurgulanır. AgentGate — yerel, offline görünüm.</p>
<script>
"use strict";
const DATA = __PAYLOAD__;
const bySeq = new Map(DATA.rows.map((row) => [row.seq, row]));
const activeTypes = new Set();

function badge(decision) {
  const span = document.createElement("span");
  const known = decision === "allow" || decision === "deny" || decision === "approve";
  span.className = "b " + (known ? "b-" + decision : "b-none");
  span.textContent = decision || "—";
  return span;
}

function cell(parent, content) {
  const td = document.createElement("td");
  if (typeof content === "object" && content !== null) { td.appendChild(content); }
  else { td.textContent = content === null || content === undefined ? "" : String(content); }
  parent.appendChild(td);
  return td;
}

function connected(seq) {
  const related = new Set();
  let cursor = bySeq.get(seq);
  while (cursor) {
    related.add(cursor.seq);
    cursor = cursor.parent_seq === null || cursor.parent_seq === undefined
      ? undefined : bySeq.get(cursor.parent_seq);
  }
  let grew = true;
  while (grew) {
    grew = false;
    for (const row of DATA.rows) {
      if (row.parent_seq !== null && row.parent_seq !== undefined
          && related.has(row.parent_seq) && !related.has(row.seq)) {
        related.add(row.seq); grew = true;
      }
    }
  }
  return related;
}

function highlight(related) {
  for (const tr of document.querySelectorAll("#rows tr")) {
    tr.classList.toggle("chain", related.has(Number(tr.dataset.seq)));
  }
}

function rowNode(row) {
  const tr = document.createElement("tr");
  tr.className = "type-" + row.type.replace(/[^a-z_]/g, "");
  tr.dataset.seq = row.seq;
  const tdSeq = cell(tr, row.seq); tdSeq.className = "seq";
  cell(tr, (row.ts || "").split("T")[1] || row.ts);
  cell(tr, row.type);
  cell(tr, row.actor);
  const tdTool = cell(tr, row.tool || "—"); tdTool.className = "tool";
  const code = document.createElement("code"); code.textContent = row.tool || "—";
  tdTool.textContent = ""; tdTool.appendChild(code);
  cell(tr, badge(row.decision));
  cell(tr, row.rule_id || "");
  cell(tr, row.risk);
  const tdSum = cell(tr, row.summary); tdSum.className = "summary";
  tr.addEventListener("click", () => highlight(connected(row.seq)));
  return tr;
}

function render() {
  const tbody = document.getElementById("rows");
  tbody.textContent = "";
  for (const row of DATA.rows) {
    if (activeTypes.size === 0 || activeTypes.has(row.type)) {
      tbody.appendChild(rowNode(row));
    }
  }
}

function buildFilters() {
  const bar = document.getElementById("filters");
  const all = document.createElement("button");
  all.className = "chip on"; all.textContent = "tümü";
  all.addEventListener("click", () => {
    activeTypes.clear();
    for (const chip of bar.children) { chip.classList.remove("on"); }
    all.classList.add("on");
    render();
  });
  bar.appendChild(all);
  for (const type of [...new Set(DATA.rows.map((row) => row.type))]) {
    const chip = document.createElement("button");
    chip.className = "chip"; chip.textContent = type;
    chip.addEventListener("click", () => {
      if (activeTypes.has(type)) { activeTypes.delete(type); }
      else { activeTypes.add(type); }
      chip.classList.toggle("on", activeTypes.has(type));
      all.classList.toggle("on", activeTypes.size === 0);
      render();
    });
    bar.appendChild(chip);
  }
}

buildFilters();
render();
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# CLI: python -m ui.timeline <events.jsonl> [--out YOL] [--title BAŞLIK]
# --------------------------------------------------------------------------- #


def main(argv: Sequence[str] | None = None) -> int:
    """Kaydedilmiş oturumu timeline HTML'ine çevirir.

    Çıkış kodları replay ile aynı sözleşme: 0 başarılı, 2 zincir bozuk
    (HTML üretilmez — bozuk oturum görüntülenmez, yalnızca raporlanır).
    """
    parser = argparse.ArgumentParser(prog="agentgate-timeline")
    parser.add_argument("events", help="JSONL olay dosyası")
    parser.add_argument(
        "--out",
        default=None,
        help="HTML çıktı yolu (varsayılan: <events>.timeline.html)",
    )
    parser.add_argument("--title", default="", help="Sayfa başlığı")
    args = parser.parse_args(sys.argv[1:] if argv is None else list(argv))

    try:
        events = load_events(args.events)
    except (ValueError, OSError) as exc:
        print(f"timeline: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.out) if args.out else Path(f"{args.events}.timeline.html")
    model = build_timeline_model(events)
    try:
        out_path.write_text(
            render_timeline_html(model, title=args.title), encoding="utf-8"
        )
    except (OSError, UnicodeEncodeError) as exc:
        # UnicodeEncodeError (ValueError alt sınıfı): argv'den gelen geçersiz
        # UTF-8 baytları ham traceback yerine anlaşılır hataya insin
        # (attack_graph ile aynı kapanış).
        print(f"timeline: {exc}", file=sys.stderr)
        return 2
    print(
        f"timeline: {out_path}"
        f" ({model.stats['events']} olay, {model.stats['calls']} çağrı,"
        f" zincir {'sağlam' if model.chain_ok else 'BOZUK'})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
