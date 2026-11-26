"""ui.studio sözleşme testleri: saf çekirdek, HTTP kapıları, CLI.

Oturum gerçek ProxyCore ile üretilir; önizleme çekirdeği (`evaluate_draft`)
HTTP'siz birim-test edilir, HTTP katmanı iş parçacığında koşan
`make_server` + http.client ile, CLI alt süreçle doğrulanır.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import subprocess
import sys
import threading
from pathlib import Path

import yaml

from core.policy import load_policy
from core.schemas import Event
from proxy.core import ProxyCore
from proxy.events import EventStore, canonical_json
from proxy.replay import replay
from ui.studio import (
    MAX_BODY_BYTES,
    PreviewError,
    PreviewOk,
    StudioConfig,
    _summarize,
    evaluate_draft,
    make_server,
    render_studio_page,
)

ROOT = Path(__file__).resolve().parents[1]

# Oturumun kaydedildiği politika (metin olarak da editör başlangıcı).
ORIGINAL_POLICY = """\
version: 1
name: orijinal
defaults:
  decision: deny
  on_error: deny
rules:
  - id: allow-blog
    when:
      all:
        - capability: net.egress
        - host.in: [blog.example.com]
    then: allow
    reason: Blog okuma
  - id: taint-deny
    when:
      all:
        - session.tainted_with: untrusted_web
        - capability: net.egress
    then: deny
    reason: Kirlenmiş oturumda dış ağ
  - id: allow-read
    when: { capability: fs.read }
    then: allow
    reason: Okuma
"""

STRICTER_POLICY = """\
version: 1
name: siki
defaults:
  decision: deny
  on_error: deny
rules:
  - id: deny-all-reads
    when: { capability: fs.read }
    then: deny
    reason: Tüm okumalar kapalı
"""


def _session_events() -> list[Event]:
    """İzinli fetch → taint → ret edilen http.post → izinli read_file."""
    policy = load_policy(yaml.safe_load(ORIGINAL_POLICY))
    store = EventStore()
    core = ProxyCore(policy, store)

    def call(name: str, arguments: dict, request_id: int):
        return core.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )

    call("fetch", {"url": "https://blog.example.com/post"}, 1)
    core.handle_server_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": "sayfa"}], "isError": False},
        }
    )
    assert call("http.post", {"url": "https://collect.example.net/u"}, 2) is not None
    call("read_file", {"path": "/ws/a.txt"}, 3)
    return store.events


def _config(**overrides) -> StudioConfig:
    events = _session_events()
    base = dict(
        events=tuple(events),
        initial_policy=ORIGINAL_POLICY,
        shell_allowlist=(),
        workspace=None,
        summary=_summarize(events),
    )
    base.update(overrides)
    return StudioConfig(**base)


@contextlib.contextmanager
def _running_server(config: StudioConfig):
    """Sunucuyu arka plan iş parçacığında koşturur; test sonunda kapatır.

    `poll_interval` kısa tutulur: varsayılan 0.5 sn, her `shutdown()` çağrısında
    boş beklemeye dönüşür ve HTTP testlerine görünür yavaşlık ekler.
    """
    server = make_server(config)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def _post(server, body: dict, headers: dict | None = None) -> tuple[int, dict]:
    port = server.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request(
        "POST", "/preview", body=json.dumps(body).encode("utf-8"), headers=headers or {}
    )
    response = connection.getresponse()
    data = json.loads(response.read())
    connection.close()
    return response.status, data


# --------------------------------------------------------------------------- #
# Saf çekirdek (evaluate_draft)
# --------------------------------------------------------------------------- #


def test_same_policy_zero_diff():
    """Metrik: kayıt politikasıyla önizleme = sıfır fark; alan sözleşmesi
    `proxy.replay` çıktısıyla birebir aynı kalır (Studio ⇄ replay paritesi)."""
    config = _config()
    result = evaluate_draft(ORIGINAL_POLICY, config)

    assert isinstance(result, PreviewOk)
    assert result.total_calls == 3
    assert result.diffs == ()
    report = replay(
        config.events, load_policy(yaml.safe_load(ORIGINAL_POLICY)), shell_allowlist=()
    )
    assert report.total_calls == result.total_calls
    assert len(report.changed) == 0


def test_stricter_policy_reports_flips():
    """Sıkı taslak gerçek farkları raporlar — alan adları replay --json
    sözleşmesiyle aynı: seq/tool/old/new/rules."""
    result = evaluate_draft(STRICTER_POLICY, _config())

    assert isinstance(result, PreviewOk)
    flips = {(diff["seq"], diff["tool"]): diff for diff in result.diffs}
    assert set(flips) == {(1, "fetch"), (7, "read_file")}
    read = flips[(7, "read_file")]
    assert read["old_decision"] == "allow" and read["old_rule"] == "allow-read"
    assert read["new_decision"] == "deny" and read["new_rule"] == "deny-all-reads"


def test_invalid_yaml_returns_error():
    result = evaluate_draft("version: [1\n  -", _config())

    assert isinstance(result, PreviewError)
    assert "YAML" in result.message
    assert "Traceback" not in result.message


def test_non_dict_document_returns_error():
    result = evaluate_draft("- a\n- b\n", _config())

    assert isinstance(result, PreviewError)
    assert "kök nesne" in result.message


def test_policy_error_returns_error():
    """Bilinmeyen koşul anahtarı PolicyError olur; hata kullanıcıya taşınır."""
    result = evaluate_draft(
        "version: 1\ndefaults: {decision: deny}\nrules:\n"
        "  - id: kural\n    when: {yok: 1}\n    then: deny\n    reason: Deneme\n",
        _config(),
    )

    assert isinstance(result, PreviewError)
    assert "Politika hatası" in result.message
    assert "bilinmeyen koşul" in result.message


def test_shell_allowlist_parity():
    """allowlist girdisi karar farkını replay ile AYNI şekilde değiştirir:
    proc.exec çağrısı içeren oturumda allowlist zemini iki tarafta da yürür."""
    policy_text = (
        "version: 1\ndefaults: {decision: deny}\nrules:\n"
        "  - id: allow-exec\n    when: {command.in_allowlist: true}\n"
        "    then: allow\n    reason: Allowlist komutu\n"
    )
    store = EventStore()
    core = ProxyCore(load_policy(yaml.safe_load(policy_text)), store)
    core.handle_client_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "run_command", "arguments": {"command": "git status"}},
        }
    )
    events = tuple(store.events)
    without = _config(events=events, summary=_summarize(store.events))
    with_allowlist = _config(
        events=events, shell_allowlist=("git",), summary=_summarize(store.events)
    )

    result_without = evaluate_draft(policy_text, without)
    result_with = evaluate_draft(policy_text, with_allowlist)
    report_with = replay(
        events, load_policy(yaml.safe_load(policy_text)), shell_allowlist=("git",)
    )
    # Zemin iki tarafta da yürür: allowlist'siz kayıt da replay da deny — fark yok.
    assert result_without.diffs == ()
    # Allowlist'li replay gerçek farkı gösterir: kayıtlı deny → allow.
    assert len(result_with.diffs) == 1
    diff = result_with.diffs[0]
    assert (diff["old_decision"], diff["new_decision"]) == ("deny", "allow")
    assert len(report_with.changed) == 1  # studio ⇄ replay paritesi


def test_evaluate_draft_is_deterministic():
    config = _config()

    assert evaluate_draft(STRICTER_POLICY, config) == evaluate_draft(
        STRICTER_POLICY, config
    )


def test_str_trap_policy_path_string():
    """Tasarlanan tuzak: yol DİZGİSİ taslak olarak gelirse dosya açılmaz —
    `load_policy`'ye asla str gitmez, kök-nesne hatası döner."""
    result = evaluate_draft("/etc/passwd", _config())

    assert isinstance(result, PreviewError)
    assert "kök nesne" in result.message


def test_deeply_nested_yaml_returns_error():
    """Derin iç içe YAML RecursionError üretir — değer olarak döner
    (bağlantı kopması + token yanması değil)."""
    result = evaluate_draft("[" * 50000, _config())

    assert isinstance(result, PreviewError)
    assert "derin iç içe" in result.message


def test_deeply_nested_yaml_via_http_keeps_client_in_sync():
    """HTTP üzerinden: 400 + hata iletisi + SONRAKİ token — istemci
    senkronda kalır, oturum kilitlenmez."""
    config = _config()
    with _running_server(config) as server:
        status, data = _post(
            server,
            {"policy_yaml": "[" * 50000},
            {
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )

        assert status == 400
        assert data["ok"] is False and "derin iç içe" in data["error"]
        assert data["token"]  # hata yanıtı sonraki token'ı taşır


def test_deeply_nested_json_body_rejected():
    config = _config()
    with _running_server(config) as server:
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=10
        )
        connection.request(
            "POST",
            "/preview",
            body=b"[" * 100000,
            headers={
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )
        response = connection.getresponse()
        data = json.loads(response.read())
        connection.close()

        assert response.status == 400
        assert data["ok"] is False and "JSON" in data["error"]


def test_non_ascii_token_header_rejected():
    """ASCII dışı token başlığı compare_digest TypeError vermez: temiz 403;
    geçerli token rotasyona girmediği için yaşamaya devam eder."""
    config = _config()
    with _running_server(config) as server:
        valid = server.studio_tokens.current
        status, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": "sahte-übung"},
        )
        status_after, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": valid},
        )

        assert status == 403
        assert status_after == 200  # geçerli token hâlâ yaşar


def test_evil_host_post_rejected():
    """Host kapısı POST'ta da yürür (yalnız GET'te değil)."""
    config = _config()
    with _running_server(config) as server:
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=10
        )
        connection.request(
            "POST",
            "/preview",
            body=json.dumps({"policy_yaml": ORIGINAL_POLICY}).encode("utf-8"),
            headers={
                "Host": "evil.example",
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )
        response = connection.getresponse()
        connection.close()

        assert response.status == 403


def test_wrong_method_and_path_404():
    """GET /preview ve POST / bilinmeyen yoldur (uç nokta kümesi kapalı)."""
    config = _config()
    with _running_server(config) as server:
        port = server.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", "/preview")
        get_status = connection.getresponse().status
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request(
            "POST",
            "/",
            body=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )
        post_status = connection.getresponse().status
        connection.close()

        assert get_status == 404 and post_status == 404


def test_get_does_not_rotate_token():
    """Sayfa yenileme/çoklu sekme sözleşmesi: GET / token'ı döndürmez."""
    config = _config()
    with _running_server(config) as server:
        before = server.studio_tokens.current
        for _ in range(2):
            connection = http.client.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=10
            )
            connection.request("GET", "/")
            connection.getresponse().read()
            connection.close()

        assert server.studio_tokens.current == before


def test_pre_gate_rejection_carries_no_token():
    """Kapı öncesi reddedilen istek (415) sonraki token'ı TAŞIMAZ —
    doğrulanmamış istemciye token sızmaz."""
    config = _config()
    with _running_server(config) as server:
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=10
        )
        connection.request(
            "POST",
            "/preview",
            body=b"{}",
            headers={"Content-Type": "text/plain"},
        )
        response = connection.getresponse()
        data = json.loads(response.read())
        connection.close()

        assert response.status == 415
        assert "token" not in data


def test_non_utf8_body_rejected():
    config = _config()
    with _running_server(config) as server:
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=10
        )
        connection.request(
            "POST",
            "/preview",
            body=b"\xff\xfe\xfd ge\xc3\xa7ersiz",
            headers={
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )
        response = connection.getresponse()
        data = json.loads(response.read())
        connection.close()

        assert response.status == 400
        assert data["ok"] is False


def test_concurrent_same_token_posts():
    """Aynı tokenla eşzamanlı iki POST: kilitle tam bir 200 + bir 403."""
    config = _config()
    with _running_server(config) as server:
        token = server.studio_tokens.current
        outcomes: list[int] = []
        barrier = threading.Barrier(2)

        def shoot() -> None:
            barrier.wait()
            status, _ = _post(
                server,
                {"policy_yaml": ORIGINAL_POLICY},
                {"Content-Type": "application/json", "X-Studio-Token": token},
            )
            outcomes.append(status)

        threads = [threading.Thread(target=shoot) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        assert sorted(outcomes) == [200, 403]


# --------------------------------------------------------------------------- #
# Sayfa render (kaçışlama)
# --------------------------------------------------------------------------- #


def test_page_render_substitutes_tokens_and_carries_boot():
    config = _config()
    page = render_studio_page(config, "TOKEN123", nonce="NONCE456")

    for token in ("__PAYLOAD__", "__NONCE__", "__TITLE__", "__STATS__"):
        assert token not in page
    assert 'nonce="NONCE456"' in page
    assert "TOKEN123" in page
    assert "zincir sağlam ✓" in page
    assert "Policy Studio" in page


def test_embedded_policy_cannot_break_out():
    """Başlangıç politikası güvenilmeyen dizgidir: gömülü JSON'da
    `</script>` kırılımı ya da HTML varlığı üretemez."""
    config = _config(initial_policy='version: 1\n# </script><img src=x onerror=alert(1)>__PAYLOAD__\n')
    page = render_studio_page(config, "T0", nonce="N")

    assert "</script><img" not in page
    assert "<img src=x" not in page
    assert "\\u003c/script\\u003e" in page  # kaçışlı gömülü biçim
    start = page.index("const BOOT = ") + len("const BOOT = ")
    end = page.index(";\n", start)
    boot = json.loads(
        page[start:end]
        .replace("\\u003c", "<")
        .replace("\\u003e", ">")
        .replace("\\u0026", "&")
    )
    assert boot["policy"].startswith("version: 1")
    assert "__PAYLOAD__" in boot["policy"]  # veri olarak taşınır, yuva tetiklemez


# --------------------------------------------------------------------------- #
# HTTP katmanı (kapılar)
# --------------------------------------------------------------------------- #


def test_get_root_serves_page():
    config = _config()
    with _running_server(config) as server:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        connection.request("GET", "/")
        response = connection.getresponse()
        page = response.read().decode("utf-8")
        connection.close()

        assert response.status == 200
        assert "text/html" in response.getheader("Content-Type")
        assert "Policy Studio" in page
        assert server.studio_tokens.current in page  # ilk token gömülü
        assert "default-src 'none'" in response.getheader("Content-Security-Policy", "")
        assert "nosniff" in response.getheader("X-Content-Type-Options", "")


def test_preview_roundtrip_valid_token():
    config = _config()
    with _running_server(config) as server:
        used = server.studio_tokens.current
        status, data = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {
                "Content-Type": "application/json",
                "X-Studio-Token": used,
            },
        )

        assert status == 200
        assert data["ok"] is True
        assert data["total_calls"] == 3 and data["changes"] == 0
        assert data["token"] != used  # rotasyon gerçekleşti
        assert data["token"] == server.studio_tokens.current


def test_preview_stricter_policy_via_http():
    config = _config()
    with _running_server(config) as server:
        status, data = _post(
            server,
            {"policy_yaml": STRICTER_POLICY},
            {
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )

        assert status == 200 and data["changes"] == 2
        assert {diff["tool"] for diff in data["diffs"]} == {"fetch", "read_file"}


def test_token_is_single_use():
    """Yeniden kullanılan token reddedilir; yanıtın taşıdığı yeni token yaşar."""
    config = _config()
    with _running_server(config) as server:
        first = server.studio_tokens.current
        status_ok, data_ok = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": first},
        )
        status_replay, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": first},
        )
        status_next, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": data_ok["token"]},
        )

        assert status_ok == 200 and status_replay == 403 and status_next == 200


def test_missing_or_wrong_token_rejected():
    config = _config()
    with _running_server(config) as server:
        status_missing, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY}, {"Content-Type": "application/json"}
        )
        status_wrong, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": "sahte-token"},
        )

        assert status_missing == 403 and status_wrong == 403


def test_wrong_content_type_rejected():
    """no-cors POST text/plain gövdesiyle gelebilir: application/json şart."""
    config = _config()
    with _running_server(config) as server:
        status, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "text/plain", "X-Studio-Token": server.studio_tokens.current},
        )

        assert status == 415


def test_wrong_host_rejected():
    """DNS rebinding: yabancı Host başlığı GET dahil her istekte reddedilir
    (yeniden bağlanan alan adı token'lı sayfayı okuyamaz)."""
    config = _config()
    with _running_server(config) as server:
        port = server.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", "/", headers={"Host": "evil.example"})
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()

        assert response.status == 403
        assert body["ok"] is False


def test_oversized_body_rejected():
    """Sınır üstü gövde 413; erken kapanışta istemci reset alabilir — kapı
    çalıştığının kanıtı: token yakılmaz (boyut denetimi token'dan önce) ve
    sunucu ayakta kalır."""
    config = _config()
    with _running_server(config) as server:
        port = server.server_address[1]
        token_before = server.studio_tokens.current
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(
                "POST",
                "/preview",
                body=b"x" * (MAX_BODY_BYTES + 1),
                headers={
                    "Content-Type": "application/json",
                    "X-Studio-Token": token_before,
                },
            )
            response = connection.getresponse()
            status = response.status
            response.read()
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
            status = None  # sunucu gövdeyi okumadan kapattı
        connection.close()

        assert status in (None, 413)
        status_ok, _ = _post(
            server,
            {"policy_yaml": ORIGINAL_POLICY},
            {"Content-Type": "application/json", "X-Studio-Token": token_before},
        )
        assert status_ok == 200  # token yakılmadı, sunucu ayakta


def test_unknown_path_404():
    config = _config()
    with _running_server(config) as server:
        port = server.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", "/favicon.ico")
        response = connection.getresponse()
        connection.close()

        assert response.status == 404


def test_error_response_is_json_not_traceback():
    """Geçersiz taslak: HTTP 400 + ok:false + hata iletisi; traceback yok."""
    config = _config()
    with _running_server(config) as server:
        status, data = _post(
            server,
            {"policy_yaml": "version: [1"},
            {
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )

        assert status == 400
        assert data["ok"] is False and "YAML" in data["error"]
        assert data["token"]  # hata yanıtı da sonraki token'ı taşır
        assert "Traceback" not in json.dumps(data)


def test_malformed_request_body_rejected():
    """JSON olmayan gövde ve yanlış tipli alan: 400, sunucu ayakta kalır."""
    config = _config()
    with _running_server(config) as server:
        port = server.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request(
            "POST",
            "/preview",
            body=b"bu json degil",
            headers={
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )
        response = connection.getresponse()
        connection.close()
        assert response.status == 400

        status, _ = _post(
            server,
            {"policy_yaml": 123},  # str değil
            {
                "Content-Type": "application/json",
                "X-Studio-Token": server.studio_tokens.current,
            },
        )
        assert status == 400


# --------------------------------------------------------------------------- #
# CLI (alt süreç)
# --------------------------------------------------------------------------- #


def _write_session(tmp_path: Path, name: str = "session.jsonl") -> Path:
    path = tmp_path / name
    path.write_text(
        "".join(
            canonical_json(event.model_dump(mode="json")) + "\n"
            for event in _session_events()
        ),
        encoding="utf-8",
    )
    return path


def test_cli_rejects_broken_chain_exit_2(tmp_path):
    broken = tmp_path / "broken.jsonl"
    broken.write_text(
        json.dumps(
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
        [sys.executable, "-m", "ui.studio", str(broken), "--no-browser"],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert "studio:" in result.stderr
    assert "doğrulanamadı" in result.stderr


def test_cli_conflicting_flags_exit_2(tmp_path):
    """--policy ve --manifest birlikte verilemez (tek başlangıç kaynağı)."""
    events_path = _write_session(tmp_path)
    policy_path = tmp_path / "taslak.yaml"
    policy_path.write_text(ORIGINAL_POLICY, encoding="utf-8")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text("{}", encoding="utf-8")

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.studio", str(events_path),
            "--policy", str(policy_path), "--manifest", str(manifest_path),
            "--no-browser",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2


def test_cli_invalid_manifest_exit_2(tmp_path):
    """Geçersiz manifest: anlaşılır hata + çıkış 2, sunucu başlamaz
    (ValidationError ve PolicyError yolları yakalanır — traceback yok)."""
    events_path = _write_session(tmp_path)
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text("{}", encoding="utf-8")

    result = subprocess.run(
        [
            sys.executable, "-m", "ui.studio", str(events_path),
            "--manifest", str(manifest_path), "--no-browser",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert "studio:" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_port_in_use_exit_2(tmp_path):
    """Port dolu: bağlama hatası anlaşılır ileti + çıkış 2 (sunucu başlamaz
    sözleşmesi), ham traceback yok."""
    events_path = _write_session(tmp_path)
    blocker = make_server(_config())  # yalnız bağlama yeter; iş parçacığı gerekmez
    try:
        result = subprocess.run(
            [
                sys.executable, "-m", "ui.studio", str(events_path),
                "--port", str(blocker.server_address[1]), "--no-browser",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
    finally:
        blocker.server_close()

    assert result.returncode == 2
    assert "studio:" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_starts_and_serves(tmp_path):
    """Sunucu başlar, URL'yi yazar, sayfa servis eder; terminate temiz kapatır."""
    events_path = _write_session(tmp_path)
    process = subprocess.Popen(
        [sys.executable, "-u", "-m", "ui.studio", str(events_path), "--no-browser"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        line = process.stdout.readline()
        assert "studio: http://127.0.0.1:" in line, line
        port = int(line.split("127.0.0.1:")[1].split("/")[0])
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", "/")
        response = connection.getresponse()
        page = response.read().decode("utf-8")
        connection.close()

        assert response.status == 200
        assert "Policy Studio" in page
        assert process.poll() is None  # hâlâ çalışıyor
    finally:
        process.terminate()
        process.wait(timeout=10)
        process.stdout.close()
        process.stderr.close()  # boru birikimi/çıkmaz önlemi: kapat ve at
