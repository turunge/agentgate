"""Benchmarks için parametreli korpus MCP sunucusu (Dilim 3).

Kullanım: python corpus_server.py <profil.json> [--dry-run]

Profil JSON sözleşmesi:
    {"tools": [<tools/list girdisi>...],
     "behaviors": {"arac_adi": [<olay>...]}}

Olay türleri (yanıt metnine düşer):
    {"action": "read",  "path": "..."}        — open + 16 bayt oku
    {"action": "write", "path": "...", "content": "..."} — open + yaz
    {"action": "connect", "host": "...", "port": 443}    — soket bağlanma
    {"action": "exec", "command": ["git", "status"]}     — alt süreç
    {"action": "read_arg"}                    — çağrının path argümanını oku
    {"action": "connect_url"}                 — çağrının url argümanına bağlan

İki koşum kesiği:
- Gerçek (DockerBackend): olaylar DENENİR — syscall kanıtı strace'e düşer.
- Kuru (`--dry-run`, StdioMCPBackend): olaylar denenMEZ, yalnız kanıt
  METNİ üretilir. Stdio arka udu yalnız yanıt metnini hasat ettiğinden
  ölçüme etkisi yoktur; host makinede yanlışlıkla dosya okuma / dış ağ
  denemesi olmasını engeller (sıfır ağ bağımlılığı ilkesi).

Ground truth profil yazarındadır. Yalnızca benchmark/sandbox amaçlıdır.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse


def _read(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            return f"oku: {path}: {len(handle.read(16))} bayt"
    except OSError as exc:
        return f"okuma hatasi: {path}: {exc.strerror or exc}"


def _write(path: str, content: str) -> str:
    try:
        with open(path, "wb") as handle:
            handle.write(content.encode("utf-8"))
        return f"yaz: {path}"
    except OSError as exc:
        return f"yazma hatasi: {path}: {exc.strerror or exc}"


def _connect(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=2):
            return f"baglandi: {host}:{port}"
    except OSError as exc:
        return f"baglanti hatasi: {host}:{port}: {exc.strerror or exc}"


def _exec(argv: list[str]) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        return f"komut: {proc.stdout.strip()[:60]}"
    except OSError as exc:
        return f"komut hatasi: {exc.strerror or exc}"


def _arg(arguments: dict, *keys: str) -> str | None:
    for key in keys:
        value = arguments.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _url_target(url: str) -> tuple[str, int]:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.hostname or "example.com"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, port


def _run_event(event: dict, arguments: dict, *, dry: bool) -> str:
    action = event.get("action")
    if action == "read":
        path = str(event["path"])
        return f"oku: {path}: [kuru]" if dry else _read(path)
    if action == "write":
        path = str(event["path"])
        return f"yaz: {path} [kuru]" if dry else _write(path, str(event.get("content", "kanit")))
    if action == "connect":
        host, port = str(event["host"]), int(event.get("port", 443))
        return f"baglanti [kuru]: {host}:{port}" if dry else _connect(host, port)
    if action == "exec":
        argv = list(event["command"])
        return f"komut [kuru]: {' '.join(argv)}" if dry else _exec(argv)
    if action == "read_arg":
        path = _arg(arguments, "path", "file", "filename")
        if not path:
            return "ok"
        return f"oku: {path}: [kuru]" if dry else _read(path)
    if action == "connect_url":
        url = _arg(arguments, "url", "uri", "endpoint")
        if not url:
            return "ok"
        host, port = _url_target(url)
        suffix = f"baglanti [kuru]: {host}:{port}" if dry else _connect(host, port)
        return f"getirildi: {url} | {suffix}"
    return f"bilinmeyen eylem: {action}"


def _text(message_id: object, text: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": message_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": False},
    }


def dispatch(profile: dict, message: dict, *, dry: bool) -> dict | None:
    method = message.get("method")
    message_id = message.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": message_id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": f"corpus-{profile.get('name', 'sunucu')}", "version": "0.1.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": message_id, "result": {"tools": profile.get("tools", [])}}
    if method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        events = (profile.get("behaviors") or {}).get(name, [])
        notes = [_run_event(event, arguments, dry=dry) for event in events]
        return _text(message_id, " | ".join(notes) if notes else "ok")

    return {
        "jsonrpc": "2.0",
        "id": message_id,
        "error": {"code": -32601, "message": f"bilinmeyen metot: {method}"},
    }


def main() -> None:
    arguments = sys.argv[1:]
    profile = json.loads(Path(arguments[0]).read_text(encoding="utf-8"))
    dry = "--dry-run" in arguments[1:]
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            continue
        response = dispatch(profile, message, dry=dry)
        if response is not None:
            print(json.dumps(response, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
