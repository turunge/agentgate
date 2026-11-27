"""Kaydedilmiş bir oturumu yeni bir politikayla yeniden değerlendirir.

Amaç: "bu politika değişikliği geçmişte neyi farklı yapardı?" sorusunu
kanıtla cevaplamak. Bağlam (taint, rate, capability) olaylardan yeniden
kurulur; kararlar politika motorundan sonra çalışma zamanındaki zemin
kurallarıyla (exec allowlist zemini) birlikte yeniden üretilir.

Onay kapısı (Faz 3): replay insanı yeniden sormaz — kayıtlı `approval`
olayının payload.outcome'unu uygular. approve kararları iki tarafta da
(eski ve yeni politika) aynı kayıtlı onayla çözülür; kayıt yoksa approve
olarak kalır. Böylece "aynı oturum + aynı politika = sıfır fark"
değişmezi korunur; politikanın deny/allow'a dönüşmesi gerçek fark olarak
raporlanır.

Bilinen sınır: saklanan argümanlar redakte edilmiştir ve kabuk allowlist'i
çalışma anındaki yapılandırmadır; replay'e `--allowlist` ile aynısı verilmelidir.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from core.normalize import command_in_allowlist, normalize_command
from core.policy import Policy, PolicyContext, decide, load_policy
from core.schemas import Capability, Event
from proxy.core import (
    constraint_floor_path,
    enforce_constraint_floors,
    enforce_exec_allowlist_floor,
)
from proxy.events import load_events

RATE_WINDOW_SECONDS = 60.0


@dataclass(frozen=True)
class ReplayDiff:
    event_id: str
    seq: int
    tool: str
    old_decision: str
    old_rule: str
    new_decision: str
    new_rule: str


@dataclass(frozen=True)
class ReplayReport:
    total_calls: int
    changed: tuple[ReplayDiff, ...]

    @property
    def has_changes(self) -> bool:
        return bool(self.changed)

    def format(self) -> str:
        if not self.changed:
            return f"{self.total_calls} araç çağrısı yeniden değerlendirildi; karar değişikliği yok."
        rows = [
            f"{'seq':>4}  {'tool':<18} {'old':<8} {'new':<8} rules",
            "-" * 78,
        ]
        for diff in self.changed:
            rows.append(
                f"{diff.seq:>4}  {diff.tool:<18} {diff.old_decision:<8} "
                f"{diff.new_decision:<8} {diff.old_rule} -> {diff.new_rule}"
            )
        rows.append("-" * 78)
        rows.append(
            f"{self.total_calls} çağrı içinde {len(self.changed)} karar değişti."
        )
        return "\n".join(rows)


def _original_decisions(events: Iterable[Event]) -> dict[str, Event]:
    decisions: dict[str, Event] = {}
    for event in events:
        if event.type == "policy_decision" and event.parent_id:
            decisions.setdefault(event.parent_id, event)
    return decisions


def _approval_records(events: Iterable[Event]) -> dict[str, dict[str, Any]]:
    """tool_call id -> o çağrının kayıtlı ilk approval olayının payload'ı."""
    records: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.type == "approval" and event.parent_id:
            records.setdefault(event.parent_id, event.payload or {})
    return records


def _resolve_decision(decision: str, approval: dict[str, Any] | None) -> str:
    """Onay kapısını replay'e özgü biçimde çözer (iki taraf için de).

    approve + kayıtlı onay olayı → payload.outcome (geçersiz değerde
    fail-closed deny). approve + kayıt yok → approve kalır: Faz 3 öncesi
    oturumlar ve yeni approve kararları aynı kıyasla eşleşir, "aynı
    politika = sıfır fark" değişmezi korunur.
    """
    if decision != "approve" or approval is None:
        return decision
    outcome = approval.get("outcome")
    return outcome if outcome in ("allow", "deny") else "deny"


def _contexts(
    events: Iterable[Event], shell_allowlist: frozenset[str]
) -> Iterable[tuple[Event, PolicyContext]]:
    """Olay akışından taint ve rate'i sırayla yeniden kurar."""
    tainted: set[str] = set()
    windows: dict[str, list[float]] = {}

    for event in events:
        if event.type == "context_inject":
            segment = (event.payload or {}).get("segment") or {}
            trust = segment.get("trust")
            if isinstance(trust, str):
                tainted.add(trust)
            continue
        if event.type != "tool_call":
            continue

        moment = event.ts.timestamp()
        tool = event.tool or ""
        window = windows.setdefault(tool, [])
        window.append(moment)
        while window and window[0] < moment - RATE_WINDOW_SECONDS:
            window.pop(0)

        capability: Capability | None = event.capability
        args = event.args or {}

        command = args.get("command") or args.get("cmd")
        env_name = None
        if capability is not None and capability.kind == "env.read":
            env_name = args.get("name") or args.get("variable") or args.get("key")
        path = args.get("path") or args.get("file") or args.get("filename")

        yield event, PolicyContext(
            capability=capability.kind if capability else None,
            tool=event.tool,
            path=str(path) if path is not None else None,
            host=capability.target
            if capability is not None and capability.kind in ("net.egress", "net.listen")
            else None,
            command=str(command) if command else None,
            in_allowlist=bool(command)
            and command_in_allowlist(str(command), shell_allowlist),
            env_name=str(env_name) if env_name else None,
            tainted=frozenset(tainted),
            rate=len(window),
        )


def replay(
    events: Sequence[Event],
    policy: Policy,
    *,
    shell_allowlist: Sequence[str] = (),
) -> ReplayReport:
    allowset = frozenset(
        normalize_command(cmd) for cmd in shell_allowlist if cmd.strip()
    )
    originals = _original_decisions(events)
    approvals = _approval_records(events)

    total = 0
    diffs: list[ReplayDiff] = []
    for event, context in _contexts(events, allowset):
        total += 1
        new = decide(policy, context)
        # Çalışma zamanındaki savunma derinliği replay'de de uygulanır:
        # aksi halde 'aynı olay -> aynı karar' değişmezi kırılırdı.
        if event.capability is not None:
            new = enforce_exec_allowlist_floor(new, event.capability, context)
        new = enforce_constraint_floors(
            new, constraint_floor_path(context.path, event.capability), event.args or {}
        )
        recorded = approvals.get(event.id)
        # Eski ve yeni kararlar aynı kayıtlı onayla çözülür: replay insanı
        # yeniden sormaz; aynı politika altında fark çıkmaz.
        new_decision = _resolve_decision(new.decision, recorded)
        original = originals.get(event.id)
        old_decision = (
            _resolve_decision(original.decision, recorded)
            if original and original.decision
            else "unknown"
        )
        old_rule = original.rule_id if original and original.rule_id else "unknown"

        if old_decision != new_decision:
            diffs.append(
                ReplayDiff(
                    event_id=event.id,
                    seq=event.seq,
                    tool=event.tool or "",
                    old_decision=old_decision,
                    old_rule=old_rule,
                    new_decision=new_decision,
                    new_rule=new.rule_id,
                )
            )

    return ReplayReport(total_calls=total, changed=tuple(diffs))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentgate-replay")
    parser.add_argument("events", help="JSONL olay dosyası")
    parser.add_argument("--policy", required=True, help="Yeniden değerlendirilecek politika")
    parser.add_argument("--workspace", default=None)
    parser.add_argument(
        "--allowlist",
        default="",
        help="Çalışma anındaki kabuk allowlist'i (virgülle ayrılmış)",
    )
    parser.add_argument("--json", action="store_true", help="Makine okunur çıktı")
    args = parser.parse_args(sys.argv[1:] if argv is None else list(argv))

    try:
        events = load_events(args.events)
    except (ValueError, OSError) as exc:
        print(f"replay: {exc}", file=sys.stderr)
        return 2

    policy = load_policy(args.policy, workspace=args.workspace)
    allowlist = tuple(cmd.strip() for cmd in args.allowlist.split(",") if cmd.strip())
    report = replay(events, policy, shell_allowlist=allowlist)

    if args.json:
        print(
            json.dumps(
                {
                    "total_calls": report.total_calls,
                    "changes": len(report.changed),
                    "diffs": [
                        {
                            "seq": diff.seq,
                            "tool": diff.tool,
                            "old_decision": diff.old_decision,
                            "old_rule": diff.old_rule,
                            "new_decision": diff.new_decision,
                            "new_rule": diff.new_rule,
                        }
                        for diff in report.changed
                    ],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(report.format())

    return 1 if report.has_changes else 0


if __name__ == "__main__":
    raise SystemExit(main())
