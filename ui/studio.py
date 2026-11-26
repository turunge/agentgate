r"""Policy Studio: kaydedilmiş oturum üzerinde anlık politika önizlemesi.

`python -m ui.studio <events.jsonl> [--policy YOL | --manifest YOL]
[--allowlist git,ls] [--workspace /ws] [--port N] [--no-browser]`

127.0.0.1'de stdlib `ThreadingHTTPServer` çalıştırır; tarayıcıdaki YAML
editöründen her değişiklikte `POST /preview` gelir, sunucu taslağı
`replay()` (saf, bellek-içi) ile yeniden değerlendirir ve karar farkını
JSON olarak döndürür — "şu an ne olurdu" (ARCHITECTURE.md §10.3).

Katman kuralı: `ui/studio.py` salt önizleyici tüketicidir — `core`,
`proxy.events`, `proxy.replay` ve `inspector.suggest`'i çağırır; kendi
politika/karar mantığı yoktur. Canlı proxy onay kuyruğu kapsam dışıdır.

Güvenlik tasarımı (yerel sunucu bir güvenlik aracına ağ yüzeyi açmaz):
- **`load_policy(str)` tuzağı kapalı:** editör metni asla `load_policy`'ye
  dizgi olarak gitmez — `yaml.safe_load` → `isinstance(dict)` →
  `load_policy(dict)`; `yaml.YAMLError` ve `PolicyError` kullanıcıya
  iletilir (fail-closed: hata = iletilebilir değer, sessiz izin yok).
- **Gövde sınırı:** 1 MiB üstü `Content-Length` → 413 (YAML şişirme kapanışı).
- **DNS rebinding:** yalnız 127.0.0.1'e bağlanır + her istekte `Host`
  doğrulaması (yabancı alan adı → 403) — yeniden bağlanan alan adı sayfayı
  (ve token'ı) okuyamaz.
- **CSRF / no-cors POST:** üç kapı — `Content-Type: application/json`
  zorunlu (415), `X-Studio-Token` özel başlığı zorunlu (403; özel başlık
  CORS ön-uçuşu da tetikler, sunucu CORS izni vermez) ve token TEK
  KULLANIMLIK: her başarılı doğrulamada yenisiyle döner, eski token 403.
- **Dosya yazma/yol yok:** uç nokta kümesi kapalıdır (`/`, `/preview`);
  istekten dosya yolu asla alınmaz; sunucu diske yazmaz. Kopyalama
  istemci tarafında (clipboard).
- **XSS:** başlangıç politikası gömülü JSON'da `\uXXXX` kaçışlarıyla
  taşınır, editör `textarea.value` ile doldurulur; fark/hata dizgileri
  (araç adı, gerekçe, `PolicyError` metni) DOM'da yalnız `textContent`
  ile kurulur — `innerHTML` yok. Sayfa CSP nonce'lu: `default-src 'none'`.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import secrets
import sys
import threading
import webbrowser
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Sequence

import yaml

from core.policy import PolicyError, load_policy
from core.schemas import Event, Manifest
from inspector.suggest import render_policy_yaml
from proxy.events import load_events, verify_chain
from proxy.replay import replay

# --------------------------------------------------------------------------- #
# Sabitler
# --------------------------------------------------------------------------- #

BIND_HOST = "127.0.0.1"
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB — politika YAML'u için bol pay
DEBOUNCE_MS = 500

# Bayrak verilmediğinde editörü dolduran geçerli başlangıç taslağı.
DEFAULT_POLICY = """\
version: 1
name: studio-taslak
description: Başlangıç taslağı — kuralları buraya yaz
defaults:
  decision: deny
  on_error: deny
rules:
  - id: hicbir-sey-izinli-degil
    when: { tool.name.matches: "*" }
    then: deny
    reason: Başlangıç taslağı
"""


# --------------------------------------------------------------------------- #
# Yapılandırma ve saf değerlendirme çekirdeği
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class StudioConfig:
    """Sunucu ömrü boyunca donuk studio durumu (istek başına değişmez)."""

    events: tuple[Event, ...]
    initial_policy: str
    shell_allowlist: tuple[str, ...]
    workspace: str | None
    summary: dict[str, Any]


@dataclass(frozen=True)
class PreviewOk:
    """Başarılı önizleme — alan sözleşmesi `proxy.replay --json` ile aynı."""

    total_calls: int
    diffs: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class PreviewError:
    """Kullanıcıya iletilebilir hata (Türkçe, ham traceback yok)."""

    message: str


def _summarize(events: Sequence[Event]) -> dict[str, Any]:
    """Başlık kartları için özet; zincir ikinci savunma olarak doğrulanır."""
    ordered = sorted(events, key=lambda event: event.seq)
    decisions = {"allow": 0, "deny": 0, "approve": 0}
    for event in ordered:
        if event.type == "policy_decision" and event.decision in decisions:
            decisions[event.decision] += 1
    return {
        "session_id": ordered[0].session_id if ordered else "",
        "events": len(ordered),
        "calls": sum(1 for event in ordered if event.type == "tool_call"),
        **decisions,
        "chain_ok": verify_chain(list(ordered)),
    }


def evaluate_draft(text: str, config: StudioConfig) -> PreviewOk | PreviewError:
    """Taslağı kaydedilmiş oturuma karşı yeniden değerlendirir (saf, G/Ç'siz).

    Boru: `yaml.safe_load` → sözlük denetimi → `load_policy(dict)` →
    `replay(events, policy, shell_allowlist=...)`. Tüm hata yolları değer
    döndürür; beklenmeyen istisna yükselir (fail-loud — sunucu istek
    iş parçacığında loglar, ayakta kalır).
    """
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return PreviewError(f"YAML hatası: {exc}")
    except RecursionError:
        return PreviewError("YAML hatası: taslak çok derin iç içe")
    if not isinstance(document, dict):
        return PreviewError("Politika kök nesne olmalı (liste/skaler geldi)")
    try:
        policy = load_policy(document, workspace=config.workspace)
    except PolicyError as exc:
        return PreviewError(f"Politika hatası: {exc}")
    except RecursionError:
        return PreviewError("Politika hatası: belge çok derin iç içe")
    report = replay(config.events, policy, shell_allowlist=config.shell_allowlist)
    return PreviewOk(
        total_calls=report.total_calls,
        diffs=tuple(
            {
                "seq": diff.seq,
                "tool": diff.tool,
                "old_decision": diff.old_decision,
                "old_rule": diff.old_rule,
                "new_decision": diff.new_decision,
                "new_rule": diff.new_rule,
            }
            for diff in report.changed
        ),
    )


# --------------------------------------------------------------------------- #
# Tek kullanımlık döner token
# --------------------------------------------------------------------------- #


class _TokenBox:
    """Tek kullanımlık token: eşleşen istek yeni token'la onaylanır,
    yeniden kullanılan/eski token reddedilir. Rotasyon kilitle korumalı."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current = secrets.token_urlsafe(32)

    @property
    def current(self) -> str:
        with self._lock:
            return self._current

    def consume(self, presented: str) -> str | None:
        """Eşleşiyorsa YENİ token'ı döndürür; eşleşmiyorsa None (403).

        `compare_digest` ASCII dışı dizgide TypeError verir — HTTP başlık
        değerleri latin-1 çözülür, sahte token ASCII dışı olabilir: erken
        red (fail-closed), geçerli token rotasyona girmez.
        """
        with self._lock:
            if not presented.isascii() or not secrets.compare_digest(
                presented, self._current
            ):
                return None
            self._current = secrets.token_urlsafe(32)
            return self._current


# --------------------------------------------------------------------------- #
# HTTP kabuğu
# --------------------------------------------------------------------------- #


class _StudioServer(ThreadingHTTPServer):
    """Yapılandırma ve token durumunu taşır; 127.0.0.1'e bağlanır."""

    def __init__(self, config: StudioConfig, port: int) -> None:
        super().__init__((BIND_HOST, port), _StudioHandler)
        self.studio_config = config
        self.studio_tokens = _TokenBox()

    @property
    def url(self) -> str:
        return f"http://{BIND_HOST}:{self.server_address[1]}/"


class _StudioHandler(BaseHTTPRequestHandler):
    """GET / → sayfa; POST /preview → değerlendirme; gerisi 404.

    Her istekte ilk kapı `Host` doğrulamasıdır (DNS rebinding kapanışı —
    GET dahil: yeniden bağlanan alan adı token'lı sayfayı okuyamaz).
    Desteklenen yöntemlerin yanıtları daima JSON'dur; istemciye asla
    traceback sızmaz. Bilinmeyen yöntemler (HEAD/OPTIONS) http.server
    varsayılan 501'ini alır — CORS başlığı bilinçli verilmez: tarayıcı
    ön-uçuşu bu yüzden geçemez (CSRF kapanışının parçası).
    """

    server_version = "AgentGateStudio/1"
    server: _StudioServer

    # -- yardımcılar ------------------------------------------------------- #

    def _host_is_local(self) -> bool:
        host = self.headers.get("Host", "")
        return host in (f"{BIND_HOST}:{self.server.server_address[1]}",
                        f"localhost:{self.server.server_address[1]}")

    def _reply_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status.value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _reject(self, status: HTTPStatus, message: str) -> None:
        self.close_connection = True  # reddedilen akışta bağlantıyı yeniden kullanma
        self._reply_json(status, {"ok": False, "error": message})

    # -- yöntemler --------------------------------------------------------- #

    def do_GET(self) -> None:  # noqa: N802 (http.server sözleşmesi)
        if not self._host_is_local():
            self._reject(HTTPStatus.FORBIDDEN, "yerel olmayan Host reddedildi")
            return
        if self.path != "/":
            self._reject(HTTPStatus.NOT_FOUND, "bilinmeyen yol")
            return
        nonce = secrets.token_urlsafe(16)
        page = render_studio_page(
            self.server.studio_config, self.server.studio_tokens.current, nonce=nonce
        )
        body = page.encode("utf-8")
        self.send_response(HTTPStatus.OK.value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; style-src 'unsafe-inline'; "
            f"script-src 'nonce-{nonce}'; connect-src 'self'",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 (http.server sözleşmesi)
        if not self._host_is_local():
            self._reject(HTTPStatus.FORBIDDEN, "yerel olmayan Host reddedildi")
            return
        if self.path != "/preview":
            self._reject(HTTPStatus.NOT_FOUND, "bilinmeyen yol")
            return
        self._handle_preview()

    def _gate_content_type_and_length(self) -> int | None:
        """Content-Type ve gövde boyutu kapıları (token'dan ÖNCE yürür —
        şişirme denemesi token yakamaz). Reddetme iletiyi yollar ve None
        döner; geçerse gövde uzunluğunu döndürür."""
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._reject(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type application/json olmalı")
            return None
        length_header = self.headers.get("Content-Length", "")
        if not length_header.isdigit():  # yalnız rakam: işaret/alt çizgi/TE yok
            self._reject(HTTPStatus.BAD_REQUEST, "geçersiz Content-Length")
            return None
        length = int(length_header)
        if length <= 0:
            self._reject(HTTPStatus.BAD_REQUEST, "gövde yok")
            return None
        if length > MAX_BODY_BYTES:
            self._reject(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "gövde sınırı aşıldı")
            return None
        return length

    def _handle_preview(self) -> None:
        """Kapılar sırayla: Content-Type → gövde boyutu → token → gövde.

        Kapıları geçen istek yeni token'la onaylanır — yanıt (hata dahil)
        her zaman sonraki token'ı taşır; kapı öncesi reddedilen istekler
        token taşımaz (doğrulanmamış istemciye sızmaz).
        """
        length = self._gate_content_type_and_length()
        if length is None:
            return
        new_token = self.server.studio_tokens.consume(
            self.headers.get("X-Studio-Token", "")
        )
        if new_token is None:
            self._reject(HTTPStatus.FORBIDDEN, "token geçersiz veya kullanılmış")
            return
        payload = self._read_json_body(length)
        if isinstance(payload, str):
            self._reply_json(
                HTTPStatus.BAD_REQUEST, {"ok": False, "error": payload, "token": new_token}
            )
            return
        result = evaluate_draft(payload["policy_yaml"], self.server.studio_config)
        if isinstance(result, PreviewError):
            self._reply_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": result.message, "token": new_token},
            )
            return
        self._reply_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "total_calls": result.total_calls,
                "changes": len(result.diffs),
                "diffs": list(result.diffs),
                "token": new_token,
            },
        )

    def _read_json_body(self, length: int) -> dict[str, Any] | str:
        """Gövdeyi okur ve biçimini doğrular; hata durumunda kullanıcıya
        iletilebilir mesaj (str), başarıda sözlük döner."""
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return "gövde JSON değil"
        except RecursionError:
            return "gövde JSON değil (çok derin iç içe)"
        if not isinstance(payload, dict) or not isinstance(payload.get("policy_yaml"), str):
            return 'gövde {"policy_yaml": "..."} olmalı'
        return payload


def make_server(config: StudioConfig, *, port: int = 0) -> _StudioServer:
    """Hazır sunucu döndürür (serve_forever çağıranın işinde); testler
    iş parçacığında koşturur. Bağlantı noktası 0 = boş gecikme noktası."""
    return _StudioServer(config, port)


def serve(
    config: StudioConfig, *, port: int = 0, open_browser: bool = True
) -> int:
    """Sunucuyu çalıştırır; Ctrl+C ile düzgün kapanır (çıkış 0)."""
    server = make_server(config, port=port)
    print(f"studio: {server.url} (Ctrl+C ile kapat)", flush=True)
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("studio: kapatıldı", flush=True)
    finally:
        server.server_close()
    return 0


# --------------------------------------------------------------------------- #
# Sayfa (satır içi CSS/JS; harici kaynak yok)
# --------------------------------------------------------------------------- #

_STAT_KEYS: tuple[str, ...] = ("events", "calls", "allow", "deny", "approve")
_STAT_LABELS: dict[str, str] = {
    "events": "olay",
    "calls": "araç çağrısı",
    "allow": "izin",
    "deny": "ret",
    "approve": "onay istendi",
}

_TOKEN_RE = re.compile(
    r"__(TITLE|SESSION|CHAIN_CLASS|CHAIN_TEXT|STATS|PAYLOAD|NONCE)__"
)

# Şablon yuvaları tek geçişte ikame edilir — yerleştirilen değerler yeniden
# taranmaz (timeline/attack_graph deseni); NONCE sunucu üretimli güvenli
# dizgidir (token_urlsafe).


def _boot_json(config: StudioConfig, token: str) -> str:
    r"""Sayfanın önyükleme verisini gömülü JSON'a çevirir.

    Başlangıç politikası, allowlist, workspace ve İLK token burada taşınır.
    `<`, `>` ve `&` `\uXXXX` gösterimine çevrilir: güvenilmeyen taslak
    metni `</script>` blok kırılımı ya da HTML varlığı üretemez; editör
    yalnız `textarea.value` ile doldurulur.
    """
    boot = {
        "policy": config.initial_policy,
        "allowlist": list(config.shell_allowlist),
        "workspace": config.workspace,
        "token": token,
        "debounce_ms": DEBOUNCE_MS,
    }
    text = json.dumps(boot, ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_studio_page(
    config: StudioConfig, token: str, *, nonce: str
) -> str:
    """Studio sayfasını üretir (saf): başlık kartları + editör + fark
    tablosu; JS tek-sıra (single-flight) debounce ile önizleme çeker."""
    heading = f"AgentGate — Policy Studio · {config.summary.get('session_id') or '?'}"
    cards = "".join(
        f'<div class="card"><span class="card-value">{config.summary.get(key, 0)}</span>'
        f'<span class="card-label">{html.escape(_STAT_LABELS[key])}</span></div>'
        for key in _STAT_KEYS
    )
    values = {
        "TITLE": html.escape(heading, quote=True),
        "SESSION": html.escape(str(config.summary.get("session_id", "")), quote=True),
        "CHAIN_CLASS": "ok" if config.summary.get("chain_ok") else "broken",
        "CHAIN_TEXT": "zincir sağlam ✓" if config.summary.get("chain_ok") else "ZİNCİR BOZUK ✗",
        "STATS": cards,
        "PAYLOAD": _boot_json(config, token),
        "NONCE": nonce,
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
  .stats { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }
  .card { background: #f1f3f4; border-radius: 8px; padding: 6px 12px;
          display: flex; flex-direction: column; min-width: 70px; }
  .card-value { font-size: 18px; font-weight: 700; }
  .card-label { font-size: 11px; opacity: .75; }
  .context { font-size: 12px; color: #5f6368; }
  main { display: grid; grid-template-columns: minmax(320px, 44%) 1fr;
         gap: 14px; padding: 14px 22px; }
  @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
  .pane { background: #fff; border: 1px solid #e2e4e8; border-radius: 8px;
          display: flex; flex-direction: column; min-height: 320px; }
  .pane-head { display: flex; align-items: center; gap: 8px;
               padding: 8px 12px; border-bottom: 1px solid #eef0f2;
               font-size: 12px; font-weight: 600; color: #3c4043; }
  .pane-head .spacer { flex: 1; }
  button { border: 1px solid #dadce0; background: #fff; border-radius: 14px;
           padding: 3px 12px; font-size: 12px; cursor: pointer; }
  button:hover { background: #f1f3f4; }
  textarea { flex: 1; min-height: 380px; resize: vertical; border: none;
             outline: none; padding: 12px;
             font: 12px/1.55 ui-monospace, "SF Mono", Menlo, monospace;
             color: #1c1e21; background: transparent; }
  .status { padding: 10px 12px; border-bottom: 1px solid #eef0f2;
            font-size: 13px; }
  .status.ok { color: #137333; }
  .status.err { color: #c5221f; white-space: pre-wrap; }
  .zerodiff { padding: 18px 12px; color: #137333; font-size: 13px; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #eef0f2;
           font-size: 13px; vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: .04em;
       color: #5f6368; }
  td.seq { color: #9aa0a6; font-variant-numeric: tabular-nums; }
  td.tool code { word-break: break-all; }
  .b { display: inline-block; padding: 1px 8px; border-radius: 10px;
       font-size: 11px; font-weight: 700; }
  .b-allow { background: #e6f4ea; color: #137333; }
  .b-deny { background: #fce8e6; color: #c5221f; }
  .b-approve { background: #fef7e0; color: #b06000; }
  .rules code { font-size: 11px; }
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
  <div class="context">allowlist: <code id="allowlist"></code> ·
    workspace: <code id="workspace"></code> · kayıtlı oturum üzerinde
    anlık replay önizlemesi</div>
</header>
<main>
  <section class="pane">
    <div class="pane-head">politika taslağı (YAML)
      <span class="spacer"></span>
      <button id="run" type="button">hemen değerlendir</button>
      <button id="copy" type="button">kopyala</button>
    </div>
    <textarea id="editor" spellcheck="false" aria-label="Politika taslağı"></textarea>
  </section>
  <section class="pane">
    <div class="status" id="status">değerlendiriliyor…</div>
    <div class="zerodiff" id="zerodiff" hidden>
      Bu taslakla karar değişikliği yok — "aynı oturum + aynı politika =
      sıfır fark".</div>
    <table>
      <thead><tr>
        <th>#</th><th>araç</th><th>eski</th><th>yeni</th><th>kurallar</th>
      </tr></thead>
      <tbody id="diffs"></tbody>
    </table>
  </section>
</main>
<p class="hint">Değişiklikten kısa bir süre sonra otomatik değerlendirme;
fark tablosu kayıtlı kararlarla yeni taslağın kararını karşılaştırır.
AgentGate — yerel, offline araç; sunucu diske yazmaz.</p>
<script nonce="__NONCE__">
"use strict";
const BOOT = __PAYLOAD__;
const editor = document.getElementById("editor");
const statusEl = document.getElementById("status");
const tbody = document.getElementById("diffs");
const zeroEl = document.getElementById("zerodiff");
document.getElementById("allowlist").textContent = BOOT.allowlist.join(", ") || "—";
document.getElementById("workspace").textContent = BOOT.workspace || "—";
editor.value = BOOT.policy;
let token = BOOT.token;
let inFlight = false;
let queued = false;
let timer = null;

function badge(decision) {
  const span = document.createElement("span");
  const known = decision === "allow" || decision === "deny" || decision === "approve";
  span.className = "b " + (known ? "b-" + decision : "b-deny");
  span.textContent = decision || "—";
  return span;
}

function setStatus(text, isError) {
  statusEl.textContent = text;
  statusEl.className = "status " + (isError ? "err" : "ok");
}

function render(data) {
  tbody.textContent = "";
  zeroEl.hidden = true;
  if (!data.ok) {
    setStatus("geçersiz taslak — " + data.error, true);
    return;
  }
  setStatus(data.total_calls + " çağrı yeniden değerlendirildi, " +
            data.changes + " karar değişikliği", false);
  if (!data.diffs.length) { zeroEl.hidden = false; return; }
  for (const diff of data.diffs) {
    const tr = document.createElement("tr");
    const tdSeq = document.createElement("td"); tdSeq.className = "seq";
    tdSeq.textContent = diff.seq; tr.appendChild(tdSeq);
    const tdTool = document.createElement("td"); tdTool.className = "tool";
    const code = document.createElement("code");
    code.textContent = diff.tool; tdTool.appendChild(code); tr.appendChild(tdTool);
    const tdOld = document.createElement("td");
    tdOld.appendChild(badge(diff.old_decision)); tr.appendChild(tdOld);
    const tdNew = document.createElement("td");
    tdNew.appendChild(badge(diff.new_decision)); tr.appendChild(tdNew);
    const tdRules = document.createElement("td"); tdRules.className = "rules";
    const ruleCode = document.createElement("code");
    ruleCode.textContent = diff.old_rule + " → " + diff.new_rule;
    tdRules.appendChild(ruleCode); tr.appendChild(tdRules);
    tbody.appendChild(tr);
  }
}

async function run() {
  if (inFlight) { queued = true; return; }
  inFlight = true;
  try {
    const response = await fetch("/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Studio-Token": token },
      body: JSON.stringify({ policy_yaml: editor.value }),
    });
    const data = await response.json();
    if (response.status === 403) {
      setStatus("oturum anahtarı eskidi — sayfayı yenile", true);
      return;
    }
    token = data.token;  // 403 yanıtında sonraki token yoktur; atama sonda
    render(data);
  } catch (error) {
    setStatus("bağlantı hatası — sunucu kapandı mı?", true);
  } finally {
    inFlight = false;
    if (queued) { queued = false; run(); }
  }
}

editor.addEventListener("input", () => {
  clearTimeout(timer);
  timer = setTimeout(run, BOOT.debounce_ms);
});
document.getElementById("run").addEventListener("click", () => {
  clearTimeout(timer);
  run();
});
document.getElementById("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(editor.value); }
  catch (error) { /* pano izni verilmemiş olabilir: sessiz geç (UX) */ }
});
run();  // başlangıç taslağının ilk önizlemesi
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# CLI: python -m ui.studio <events.jsonl> [...]
# --------------------------------------------------------------------------- #


def _initial_policy(args: argparse.Namespace) -> str:
    """Başlangıç taslağını çözer; yollar yalnız CLI'dan gelir (HTTP'ten asla)."""
    if args.policy is not None:
        return Path(args.policy).read_text(encoding="utf-8")
    if args.manifest is not None:
        manifest = Manifest.model_validate(
            json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        )
        return render_policy_yaml(manifest)
    return DEFAULT_POLICY


def _build_parser() -> argparse.ArgumentParser:
    """CLI çözümleyicisi: bayrak kümesi küçük ve karşılıklı dışlı tutulur."""
    parser = argparse.ArgumentParser(prog="agentgate-studio")
    parser.add_argument("events", help="JSONL olay dosyası")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--policy", help="başlangıç taslağı (YAML dosyası)")
    source.add_argument("--manifest", help="manifestten taslak üret (JSON dosyası)")
    parser.add_argument(
        "--allowlist",
        default="",
        help="virgülle ayrılmış kabuk allowlist (replay paritesi)",
    )
    parser.add_argument("--workspace", default=None, help="çalışma alanı kökü")
    parser.add_argument(
        "--port", type=int, default=0, help="bağlantı noktası (0 = otomatik)"
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="tarayıcıyı otomatik açma"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Studio'yu başlatır.

    Çıkış kodları kardeşleriyle aynı sözleşme: 0 normal kapanış (Ctrl+C);
    2 yükleme hataları — bozuk zincir, okunamayan/geçersiz girdi, çakışan
    bayraklar, bağlanamama (port dolu) — sunucu hiç başlamaz.
    """
    args = _build_parser().parse_args(sys.argv[1:] if argv is None else list(argv))

    try:
        events = load_events(args.events)
    except (ValueError, OSError) as exc:
        print(f"studio: {exc}", file=sys.stderr)
        return 2
    try:
        initial_policy = _initial_policy(args)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        PolicyError,
    ) as exc:
        print(f"studio: başlangıç taslağı yüklenemedi: {exc}", file=sys.stderr)
        return 2

    config = StudioConfig(
        events=tuple(events),
        initial_policy=initial_policy,
        shell_allowlist=tuple(
            command.strip() for command in args.allowlist.split(",") if command.strip()
        ),
        workspace=args.workspace,
        summary=_summarize(events),
    )
    try:
        return serve(config, port=args.port, open_browser=not args.no_browser)
    except OSError as exc:  # bağlanamama (ör. port kullanımda): sunucu başlamaz
        print(f"studio: sunucu başlatılamadı: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
