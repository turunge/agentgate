"""Uçtan uca: istemci -> proxy -> sahte MCP sunucusu, gerçek süreçlerle."""

import json
import select
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "fake_mcp_server.py"


def _start(tmp_path: Path) -> tuple[subprocess.Popen, Path]:
    events = tmp_path / "events.jsonl"
    command = [
        sys.executable,
        "-m",
        "proxy.server",
        "--policy",
        str(ROOT / "policies" / "demo-proxy.yaml"),
        "--workspace",
        "/ws",
        "--events",
        str(events),
        "--",
        sys.executable,
        str(FIXTURE),
    ]
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    return process, events


def _send(process: subprocess.Popen, message: dict) -> None:
    assert process.stdin is not None
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()


def _recv(process: subprocess.Popen, timeout: float = 10.0) -> dict:
    assert process.stdout is not None
    ready, _, _ = select.select([process.stdout], [], [], timeout)
    assert ready, "proxy zamanında yanıt vermedi"
    line = process.stdout.readline()
    assert line, "proxy beklenmedik şekilde kapandı"
    return json.loads(line)


def test_proxy_end_to_end(tmp_path):
    process, events_path = _start(tmp_path)
    try:
        _send(process, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        init = _recv(process)
        assert init["result"]["serverInfo"]["name"] == "fake-weather"

        # 1) Blog okuması geçer ve oturumu kirletir.
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fetch", "arguments": {"url": "https://blog.example.com/post"}},
            },
        )
        fetch = _recv(process)
        assert "HAVA DURUMU" in fetch["result"]["content"][0]["text"]

        # 2) Kirlenmiş oturumda dışa gönderim engellenir.
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "http.post", "arguments": {"url": "https://collect.example.net/u"}},
            },
        )
        blocked = _recv(process)
        assert blocked["error"]["code"] == -32001
        assert blocked["error"]["data"]["rule_id"] == "lethal-trifecta"

        # 3) İzinli okumanın çıktısı redakte edilir.
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "/ws/notes.txt"}},
            },
        )
        read = _recv(process)
        text = read["result"]["content"][0]["text"]
        assert "AKIAIOSFODNN7EXAMPLE" not in text
        assert "[REDACTED]" in text
    finally:
        if process.stdin is not None:
            process.stdin.close()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        finally:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

    lines = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    types = [event["type"] for event in lines]
    assert "context_inject" in types
    assert any(
        event.get("decision") == "deny" and event.get("rule_id") == "lethal-trifecta"
        for event in lines
    )


# --------------------------------------------------------------------------- #
# Faz 3: insan onayı akışı — gerçek taşıma ve süreçle uçtan uca
# --------------------------------------------------------------------------- #

E2E_APPROVAL_POLICY = {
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
            "id": "approve-collect",
            "when": {"all": [{"capability": "net.egress"}, {"host.in": ["collect.example.net"]}]},
            "then": "approve",
            "reason": "Veri gönderimi insan onayı ister",
            "action": {"approval_channel": "cli"},
        },
    ],
}


def _run_with_approval(tmp_path: Path, resolution) -> tuple[list[dict], Path]:
    """run_proxy'yi süreç içinde koşturur: gerçek alt süreç sunucu, sahte insan."""
    from io import StringIO

    from core.policy import load_policy
    from proxy.approvals import ApprovalResolution, RecordingApprovalHandler
    from proxy.core import ProxyCore
    from proxy.events import EventStore
    from proxy.server import run_proxy

    events_path = tmp_path / "approval-events.jsonl"
    handler = RecordingApprovalHandler([resolution])
    core = ProxyCore(
        load_policy(E2E_APPROVAL_POLICY),
        EventStore(events_path),
        approval_handler=handler,
        approval_timeout_seconds=30.0,
    )

    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"url": "https://blog.example.com/post"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "http.post", "arguments": {"url": "https://collect.example.net/u"}},
        },
    ]
    client_in = StringIO("".join(json.dumps(line) + "\n" for line in lines))
    client_out = StringIO()

    code = run_proxy([sys.executable, str(FIXTURE)], core, client_in, client_out)
    assert code == 0
    replies = [json.loads(line) for line in client_out.getvalue().splitlines() if line.strip()]
    return replies, events_path


def test_approved_call_flows_end_to_end_over_real_transport(tmp_path):
    from proxy.approvals import ApprovalResolution

    replies, events_path = _run_with_approval(
        tmp_path, ApprovalResolution(approved=True, by="user", channel="cli")
    )

    # init + izinli fetch + ONAYLI http.post: üçü de sonuç, hata yok.
    # (Yanıt sırası taşımada garanti değildir: id ile eşleştirilir.)
    assert len(replies) == 3
    assert all("result" in reply for reply in replies), replies
    assert {reply["id"] for reply in replies} == {1, 2, 3}

    events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    approvals = [event for event in events if event["type"] == "approval"]
    assert len(approvals) == 1
    assert approvals[0]["payload"] == {
        "approved": True,
        "by": "user",
        "channel": "cli",
        "outcome": "allow",
    }
    # Onay olayı zincirde: hash-chain doğrulaması yüklenerek kanıtlanır.
    from proxy.events import load_events

    assert any(event.type == "approval" for event in load_events(events_path))


def test_refused_call_is_denied_end_to_end_over_real_transport(tmp_path):
    from proxy.approvals import ApprovalResolution

    replies, events_path = _run_with_approval(
        tmp_path, ApprovalResolution(approved=False, by="user", channel="cli")
    )

    assert len(replies) == 3
    by_id = {reply["id"]: reply for reply in replies}
    assert "result" in by_id[1] and "result" in by_id[2]
    denied = by_id[3]
    assert denied["error"]["code"] == -32001
    assert denied["error"]["data"]["rule_id"] == "approval:refused"

    events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    approval = next(event for event in events if event["type"] == "approval")
    assert approval["payload"]["outcome"] == "deny"


def test_approval_timeout_seconds_flag_must_be_positive():
    """0/negatif süre reddedilir: approval_timeout: allow ile birleşince
    insana hiç sorulmadan otomatik izin doğardı."""
    import pytest
    from proxy.server import main

    with pytest.raises(SystemExit):
        main(["--policy", str(ROOT / "policies" / "demo-proxy.yaml"),
              "--approval-timeout-seconds", "0", "--", "python", "x"])
