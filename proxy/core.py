"""MCP mesajlarını kesen, politika uygulayan ve olay üreten çekirdek.

Taşımadan bağımsızdır: stdio, HTTP veya test kancası aynı sınıfı kullanır.
"""

from __future__ import annotations

import functools
import hashlib
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from core.normalize import command_in_allowlist, is_within, normalize_command
from core.policy import Decision, Policy, PolicyContext, decide
from core.schemas import Capability, Event
from proxy.approvals import (
    ApprovalHandler,
    ApprovalRequest,
    ApprovalResolution,
)
from proxy.capabilities import estimate_risk, resolve_capability
from proxy.events import EventStore, canonical_json, new_ulid
from proxy.provenance import SegmentRegistry, match_args

DENY_ERROR_CODE = -32001
APPROVAL_ERROR_CODE = -32002
TAINT_WINDOW_SECONDS = 60.0

EXEC_ALLOWLIST_FLOOR_RULE = "hard:exec-allowlist"
CLAMP_PATH_FLOOR_RULE = "hard:clamp-path"
REWRITE_HOST_FLOOR_RULE = "hard:rewrite-host"

# Onay kapısının sentetik kural kimlikleri (Faz 3): policy_decision'daki
# approve kuralının ardından insan/kanal tarafının verdiği nihai kararı
# işaretler. Reddi yanıtlarında -32001 ile döner.
APPROVAL_REFUSED_RULE = "approval:refused"
APPROVAL_TIMEOUT_RULE = "approval:timeout"
APPROVAL_CHANNEL_ERROR_RULE = "approval:channel-error"

# Geçerli onay çözümleme kaynakları: olay şemasındaki by enum'u ile hizalı.
_APPROVAL_BYS = frozenset({"user", "timeout", "channel-error"})


def _raw_command(args: dict[str, Any]) -> str | None:
    """Argümanlardan ham komut dizgisini çıkarır (onay prompt'u için).

    Eşlenmemiş araçlarda capability hedefi yalnızca ilk sözcüğü taşır;
    insan tam komut zincirini görmelidir (kör onay kapanışı).
    """
    command = args.get("command") or args.get("cmd")
    return str(command) if command else None


def enforce_exec_allowlist_floor(
    decision: Decision, capability: Capability, context: PolicyContext
) -> Decision:
    """Savunma derinliği: allowlist dışı proc.exec asla SESSİZCE izin verilemez.

    Politika koşulsuz 'allow' derse bile komut zinciri allowlist'e
    takılıyorsa karar deny'e iner. approve/deny kararları değişmez: insan
    onayı kapısı açık kalır. Proxy ve replay aynı işlevi paylaşır —
    aksi halde 'aynı olay -> aynı karar' değişmezi kırılırdı.
    """
    if decision.decision != "allow" or capability.kind != "proc.exec":
        return decision
    if context.command is None or context.in_allowlist:
        return decision
    return Decision(
        "deny",
        rule_id=EXEC_ALLOWLIST_FLOOR_RULE,
        reason="Allowlist dışı komut zinciri otomatik izinle geçemez (savunma derinliği)",
    )


def constraint_floor_path(path: str | None, capability: Capability | None) -> str | None:
    """Kısıt zemini için yol: politika bağlam yolu, yoksa fs hedefi.

    Politika koşulları yolu path/file/filename anahtarlarından çıkarır;
    eşlenmiş fs.read/fs.write araçlarında yol başka bir anahtarla
    (target/url/…) gelirse capability katmanı onu hedef olarak zaten
    ÇÖZMÜŞTÜR — zemin bu hedefe düşer (alternatif anahtarla kök dışına
    kaçış kapanır). Yol hiç çözülemiyorsa None döner ve zemin koşulsuz
    geçer; ancak eşlenmiş bir fs aracında hedef araç adına düşüyorsa
    (tanınmayan anahtar) zemin bunu kök içinde SAYMAZ (fail-closed).
    """
    if path is not None:
        return path
    if capability is not None and capability.kind in ("fs.read", "fs.write"):
        return capability.target
    return None


def enforce_constraint_floors(
    decision: Decision, path: str | None, args: dict[str, Any]
) -> Decision:
    """Kısıt zeminleri: uygulanamayan kısıt çağrıyı geçiremez (fail-closed).

    Politika allow/approve kararına kısıt eklediyse kısıt KARŞILANABİLMELİDİR:
    (1) clamp_path — yol kök içinde olmalı; kök dışı veya tabanı bilinmeyen
    göreli yol reddedilir (path.within paritesi). (2) rewrite_host — hedef
    geçerli bir dizgi olmalı ve url/uri/endpoint taşıyıcılarındaki her dizgi
    yeniden yazılabilir olmalı; şemasız değerler https varsayımıyla
    mutlaklaştırılır (host_from_url paritesi), çözümlenemeyen değer
    reddedilir. approve da düşer: insan onayı çağrıyı onar, kısıtı onaramaz.
    Proxy ve replay aynı işlevi paylaşır — aksi halde 'aynı olay → aynı
    karar' değişmezi kırılırdı.
    """
    if decision.decision not in ("allow", "approve"):
        return decision
    for constraint in decision.constraints:
        root = constraint.get("clamp_path")
        if root is not None and path is not None and not is_within(path, str(root)):
            return Decision(
                "deny",
                rule_id=CLAMP_PATH_FLOOR_RULE,
                reason=f"clamp_path kısıtı kök dışı yolu geçiremez (kök: {root})",
            )
        if "rewrite_host" in constraint:
            target = constraint["rewrite_host"]
            if not (isinstance(target, str) and target):
                return Decision(
                    "deny",
                    rule_id=REWRITE_HOST_FLOOR_RULE,
                    reason="rewrite_host kısıt değeri boş veya geçersiz",
                )
            if _has_unrewritable_url(args):
                return Decision(
                    "deny",
                    rule_id=REWRITE_HOST_FLOOR_RULE,
                    reason="rewrite_host kısıtı URL'yi yeniden yazamadı (fail-closed)",
                )
    return decision


# rewrite_host kısıtının dokunduğu URL taşıyıcı anahtarlar.
_URL_KEYS = ("url", "uri", "endpoint")


def _absolute_url(url: str) -> str | None:
    """Yeniden yazım için mutlak URL'ye normalize eder; çözümlenemeyen None.

    Şemasız ve protokol-göreli değerler https varsayımıyla mutlaklaştırılır
    (capability katmanının host_from_url varsayımıyla parite). Bozuk
    IPv6/Netloc değerleri urlsplit'in ValueError'u YAKALANIR — taşıma asla
    düşmez; çözümlenemeyen değer zemine reddedilir.
    """
    if "://" in url:
        candidate = url
    elif url.startswith("//"):
        candidate = "https:" + url
    else:
        candidate = "https://" + url
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if not parsed.netloc:
        return None
    return candidate


def _replace_netloc(url: str, target: str) -> str | None:
    """URL'nin netloc'unu hedefle TÜMÜYLE değiştirir; çözümlenemeyen None.

    Şema/yol/sorgu/fragment korunur; netloc (port dahil, userinfo dahil
    değil) politikanın yazdığı hedef olur. Şemasız girdide iletilen URL
    https ile mutlaklaşır — deterministik normalizasyon.
    """
    candidate = _absolute_url(url)
    if candidate is None:
        return None
    parsed = urlsplit(candidate)
    return urlunsplit(parsed._replace(netloc=target))


def _has_unrewritable_url(args: dict[str, Any]) -> bool:
    """URL taşıyıcı anahtarlarda çözümlenemeyen dizgi var mı?"""
    for key in _URL_KEYS:
        value = args.get(key)
        if isinstance(value, str) and _absolute_url(value) is None:
            return True
    return False


def _apply_rewrite_host(
    message: dict[str, Any], constraints: tuple[dict[str, Any], ...]
) -> None:
    """rewrite_host kısıtını İLETİLEN mesajın URL argümanlarına uygular.

    Kısıt iletim-zamanlıdır: karar (dolayısıyla replay) değişmez —
    uygulanabilirlik zeminle denetlenir. Denetim izinde dürüstlük korunur:
    tool_call olayı orijinal argümanları, policy_decision olayı kısıt
    değerini taşır. Listedeki İLK geçerli rewrite_host kazanır
    (deterministik; çoklu kısıt belgelenmiştir).
    """
    target = next(
        (str(item.get("rewrite_host")) for item in constraints if item.get("rewrite_host")),
        None,
    )
    if target is None:
        return
    params = message.get("params") or {}
    args = params.get("arguments") or params.get("args")
    if not isinstance(args, dict):
        return
    for key in _URL_KEYS:
        value = args.get(key)
        if not isinstance(value, str):
            continue
        rewritten = _replace_netloc(value, target)
        if rewritten is not None:
            args[key] = rewritten


@dataclass
class _PendingCall:
    event_id: str
    tool: str
    capability: Capability
    constraints: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    @property
    def taints_session(self) -> bool:
        # Dış içerik (net.egress) 'untrusted_web', yerel dosya içeriği
        # (fs.read) 'file' taint'i üretir: lethal trifecta ikisini de
        # politikada kullanabilir.
        return self.capability.kind in ("net.egress", "fs.read")

    @property
    def taint_label(self) -> str:
        return "untrusted_web" if self.capability.kind == "net.egress" else "file"


def _extract_text(result: Any) -> str:
    if not isinstance(result, dict):
        return ""
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    return "\n".join(
        item.get("text", "") for item in content if isinstance(item, dict) and "text" in item
    )


@functools.lru_cache(maxsize=32)
def _compiled_redaction_patterns(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    """Redaksiyon desenlerini derleyip önbelleğe alır (sıcak yol: her araç
    sonucunda tekrar tekrar re.compile edilmez — GEMINI.md §4.5)."""
    return tuple(re.compile(pattern) for pattern in patterns)


def _redact_text_items(message: dict[str, Any], patterns: list[str]) -> dict[str, Any]:
    """Sonuçtaki metin içeriklerine redaksiyon uygular; mesajı yerinde değiştirir."""
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    content = result.get("content")
    if not isinstance(content, list):
        return message
    compiled = _compiled_redaction_patterns(tuple(patterns))
    for item in content:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            text = item["text"]
            for pattern in compiled:
                text = pattern.sub("[REDACTED]", text)
            item["text"] = text
    return message


class ProxyCore:
    def __init__(
        self,
        policy: Policy,
        store: EventStore,
        *,
        shell_allowlist: tuple[str, ...] = (),
        approval_handler: ApprovalHandler | None = None,
        approval_timeout_seconds: float = 60.0,
    ) -> None:
        self.policy = policy
        self.store = store
        self.shell_allowlist = {normalize_command(cmd) for cmd in shell_allowlist if cmd.strip()}
        self.approval_handler = approval_handler
        self.approval_timeout_seconds = approval_timeout_seconds
        self.tainted: set[str] = set()
        # Katman B: enjekte segmentlerin bellek-içi kaydı (olayda yalnız
        # özet yaşar); provenance salt denetim/görüntü verisidir — kararlar
        # ve replay paritesi değişmez.
        self._segments = SegmentRegistry()
        self._pending: dict[Any, _PendingCall] = {}
        self._calls: dict[str, deque[float]] = defaultdict(deque)

    # ------------------------------------------------------------------ #
    # İstemci -> sunucu yönü
    # ------------------------------------------------------------------ #

    def handle_client_message(self, message: Any) -> dict[str, Any] | None:
        """None dönerse mesaj sunucuya iletilir; dict dönerse istemciye yazılır."""
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return None

        params = message.get("params") or {}
        tool = str(params.get("name") or "")
        raw_args = params.get("arguments") or params.get("args") or {}
        args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}

        capability = resolve_capability(tool, args)
        context = self._context(tool, args, capability)
        risk = estimate_risk(capability, tainted=bool(self.tainted))

        call_event = self.store.append(
            {
                "actor": "agent",
                "type": "tool_call",
                "tool": tool,
                "args": args,
                "capability": capability.model_dump(),
                "provenance": [
                    ref.model_dump() for ref in match_args(args, self._segments.records)
                ],
                "risk": risk,
            }
        )

        decision = decide(self.policy, context)
        decision = enforce_exec_allowlist_floor(decision, capability, context)
        decision = enforce_constraint_floors(
            decision, constraint_floor_path(context.path, capability), args
        )
        self.store.append(
            {
                "actor": "system",
                "type": "policy_decision",
                "parent_id": call_event.id,
                "decision": decision.decision,
                "constraints": list(decision.constraints),
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "risk": risk,
            }
        )

        if decision.decision == "approve" and self.approval_handler is not None:
            # Faz 3: onay kapısı. Kanal yoksa (handler None) approve, aşağıdaki
            # genel dala düşer: -32002, onay olayı yazılmaz (eski davranış).
            gate = self._approval_gate(
                call_event, message.get("id"), tool, capability, decision, risk, args
            )
            if gate is not None:
                return gate
            self._register_pending(message, call_event, tool, capability, decision)
            _apply_rewrite_host(message, decision.constraints)
            return None

        if decision.decision == "allow":
            self._register_pending(message, call_event, tool, capability, decision)
            _apply_rewrite_host(message, decision.constraints)
            return None

        return self._blocked_reply(message.get("id"), decision.decision, decision.rule_id, decision.reason)

    def _register_pending(
        self,
        message: dict[str, Any],
        call_event: Event,
        tool: str,
        capability: Capability,
        decision: Decision,
    ) -> None:
        """Onaylı/izinli çağrı için yanıt takibini kurar: kısıtlar
        (redaksiyon), tool_result ve taint pending üzerinden yürür — bir
        onay tüm oturuma güven vermez, sonuç yine kirletir."""
        request_id = message.get("id")
        if request_id is not None:
            self._pending[request_id] = _PendingCall(
                event_id=call_event.id,
                tool=tool,
                capability=capability,
                constraints=decision.constraints,
            )

    def _approval_gate(
        self,
        call_event: Event,
        request_id: Any,
        tool: str,
        capability: Capability,
        decision: Decision,
        risk: int,
        args: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Onay kanalını çözer; reddedildiyse istemci yanıtı, geçtiyse None.

        Kanal sözleşmesi dar tutulmaz: resolve beklenmedik istisna
        yükseltirse veya sözleşme dışı `by` döndürürse çözümleme kanal
        hatasına iner — taşıma ayakta kalır, karar fail-closed deny'dir ve
        onay olayı yine yazılır.
        """
        handler = self.approval_handler
        assert handler is not None  # çağıran None'u zaten ayırt etti
        request = ApprovalRequest(
            tool=tool,
            capability=capability,
            rule_id=decision.rule_id,
            reason=decision.reason,
            risk=risk,
            channel=decision.approval_channel or "cli",
            command=_raw_command(args),
        )
        if request.channel != handler.channel:
            # İstenen kanal yapılandırılmamış (ör. 'ui' Faz 5'te): çağrı
            # hiçbir kanala düşmeden fail-closed reddedilir.
            resolution = ApprovalResolution(
                approved=False, by="channel-error", channel=request.channel
            )
        else:
            try:
                resolution = handler.resolve(
                    request, timeout_seconds=self.approval_timeout_seconds
                )
            except Exception:  # noqa: BLE001 - kanal hatası: fail-closed, taşıma ayakta
                resolution = ApprovalResolution(
                    approved=False, by="channel-error", channel=request.channel
                )
        if resolution.by not in _APPROVAL_BYS:
            # Sözleşme dışı çözümleme kaynağı: olay şemasındaki by enum'una
            # iner; approved değeri de güvenilmez sayılır.
            resolution = ApprovalResolution(
                approved=False, by="channel-error", channel=resolution.channel
            )

        outcome, rule_id, reason = self._apply_resolution(
            call_event, tool, risk, resolution
        )
        if outcome == "allow":
            return None
        return self._blocked_reply(request_id, "deny", rule_id, reason)

    def _apply_resolution(
        self,
        call_event: Event,
        tool: str,
        risk: int,
        resolution: ApprovalResolution,
    ) -> tuple[str, str, str]:
        """Çözümlemeyi politika değerlerine bağlar; (karar, rule_id, reason)
        döner ve `approval` olayını zincire yazar.

        B1 değişmezi: kanal hatası approval_timeout değerinden bağımsız
        olarak HER ZAMAN deny çevirir; yalnızca gerçek zaman aşımı
        politikanın defaults.approval_timeout değerine saygı duyar.
        approval_timeout 'approve' ise (döngüsel değer) fail-closed deny'ye
        kıstıklanır. Olayın actor'ü: insan kararıysa 'user', sistem
        kararıysa (zaman aşımı / kanal hatası) 'system'.
        """
        outcome = "deny"
        if resolution.approved:
            outcome = "allow"
        elif (
            resolution.by == "timeout"
            and self.policy.defaults.approval_timeout == "allow"
        ):
            outcome = "allow"

        rule_id, reason = {
            "user": (APPROVAL_REFUSED_RULE, "İnsan onayı reddetti"),
            "timeout": (APPROVAL_TIMEOUT_RULE, "Onay zaman aşımı"),
            "channel-error": (APPROVAL_CHANNEL_ERROR_RULE, "Onay kanalı kullanılamıyor"),
        }[resolution.by]

        self.store.append(
            {
                "actor": "user" if resolution.by == "user" else "system",
                "type": "approval",
                "parent_id": call_event.id,
                "tool": tool,
                "risk": risk,
                "payload": {
                    "approved": resolution.approved,
                    "by": resolution.by,
                    "channel": resolution.channel,
                    "outcome": outcome,
                },
            }
        )
        return outcome, rule_id, reason

    def _context(self, tool: str, args: dict[str, Any], capability: Capability) -> PolicyContext:
        now = time.monotonic()
        window = self._calls[tool]
        window.append(now)
        while window and window[0] < now - TAINT_WINDOW_SECONDS:
            window.popleft()

        command = args.get("command") or args.get("cmd")
        in_allowlist = (
            bool(command)
            and command_in_allowlist(str(command), self.shell_allowlist)
        )

        env_name = None
        if capability.kind == "env.read":
            # capabilities.py/static.py anahtar paritesi: name/variable/key.
            env_name = args.get("name") or args.get("variable") or args.get("key")

        # capabilities.py/static.py anahtar paritesi: path/file/filename.
        path = args.get("path") or args.get("file") or args.get("filename")

        return PolicyContext(
            capability=capability.kind,
            tool=tool,
            path=str(path) if path is not None else None,
            host=capability.target if capability.kind in ("net.egress", "net.listen") else None,
            command=str(command) if command else None,
            in_allowlist=in_allowlist,
            env_name=str(env_name) if env_name else None,
            tainted=frozenset(self.tainted),
            rate=len(window),
        )

    @staticmethod
    def _blocked_reply(
        request_id: Any, decision: str, rule_id: str, reason: str
    ) -> dict[str, Any]:
        if decision == "approve":
            code, text = APPROVAL_ERROR_CODE, "AgentGate: insan onayı gerekli"
        else:
            code, text = DENY_ERROR_CODE, "AgentGate: çağrı reddedildi"
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {
                "code": code,
                "message": text,
                "data": {"decision": decision, "rule_id": rule_id, "reason": reason},
            },
        }

    # ------------------------------------------------------------------ #
    # Sunucu -> istemci yönü
    # ------------------------------------------------------------------ #

    def handle_server_message(self, message: Any) -> Any:
        if not isinstance(message, dict):
            return message

        request_id = message.get("id")
        pending = self._pending.pop(request_id, None) if request_id is not None else None
        if pending is None:
            return message

        result = message.get("result")
        text = _extract_text(result)

        patterns = [
            pattern
            for constraint in pending.constraints
            for pattern in constraint.get("redact_patterns", [])
        ]
        if patterns:
            message = _redact_text_items(message, patterns)
            text = _extract_text(message.get("result"))

        digest_source = text if text else canonical_json(result)
        self.store.append(
            {
                "actor": "tool",
                "type": "tool_result",
                "parent_id": pending.event_id,
                "tool": pending.tool,
                "payload": {
                    "output_sha256": hashlib.sha256(digest_source.encode("utf-8")).hexdigest(),
                    "length": len(text),
                },
            }
        )

        if pending.taints_session and "error" not in message:
            self.tainted.add(pending.taint_label)
            segment_id = new_ulid()
            # Katman B: içeriğin kendisi yalnız burada, bellekte yaşar
            # (olaya content_sha256 özeti yazılır — gizlilik sözleşmesi).
            self._segments.add(
                segment_id=segment_id,
                trust=pending.taint_label,
                source_ref=f"{pending.tool} çıktısı",
                content=digest_source,
            )
            self.store.append(
                {
                    "actor": "tool",
                    "type": "context_inject",
                    "parent_id": pending.event_id,
                    "risk": 40,
                    "payload": {
                        "segment": {
                            "segment_id": segment_id,
                            "trust": pending.taint_label,
                            "source_ref": f"{pending.tool} çıktısı",
                            "content_sha256": hashlib.sha256(
                                digest_source.encode("utf-8")
                            ).hexdigest(),
                            "length": len(text),
                        }
                    },
                }
            )

        return message
