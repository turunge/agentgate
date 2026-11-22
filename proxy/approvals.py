"""İnsan onayı kanalları (Faz 3).

`ProxyCore` approve kararını buradaki `ApprovalHandler` sözleşmesine
bağlar: kanal insanı sorar, çözümleme (onaylandı / reddedildi / zaman
aşımı / kanal hatası) `ApprovalResolution` olarak döner. Kararın politika
değerine bağlanması (zaman aşımında `defaults.approval_timeout`, kanal
hatasında daima deny) proxy çekirdeğindedir; kanal yalnızca cevayı taşır.

Bilinçli sınırlar: yalnızca `cli` kanalı uygulanır (`ui` Faz 5, `webhook`
stretch). stdio taşımasında istemci protokolü stdin/stdout'ta aktığından
CLI prompt'u doğrudan /dev/tty üzerinden yapılır — borular asla
karışmaz.
"""

from __future__ import annotations

import re
import select
import time
from dataclasses import dataclass
from typing import Literal, Sequence, TextIO

from core.schemas import Capability

ApprovalChannel = Literal["ui", "cli", "webhook"]

# /dev/tty yoksa (CI, borulu çalıştırma) kanal açılamaz: ProxyCore handler
# alamaz ve approve çağrıları -32002 ile reddedilir (fail-closed).
DEFAULT_TTY_PATH = "/dev/tty"

_APPROVED_ANSWERS = frozenset({"y", "yes", "e", "evet"})

# Prompt'ta gösterilen komut kesitinin üst sınırı: okunabilirlik için;
# kesme '...(kırpıldı)' ile işaretlenir, gizlice sessizleştirmez.
_COMMAND_PROMPT_MAX = 512

# Prompt alanlarındaki kontrol karakterleri (satır sonu, ANSI kaçışları
# dahil) görünür kaçışa çevrilir: istemci kontrollü dizgiler sahte prompt
# satırı üretemez (prompt enjeksiyonu kapanışı).
_PROMPT_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_prompt_field(value: str) -> str:
    """Prompt alanını tek satıra indirger; kontrol karakterlerini görünür
    kaçışa çevirir."""
    return _PROMPT_CONTROL_RE.sub(lambda match: f"\\x{ord(match.group()):02x}", value)


@dataclass(frozen=True)
class ApprovalRequest:
    """Onay kanalına giden soru: hangi araç, hangi kural, hangi kanal.

    `command` (varsa) proc.exec çağrısının TAM komut dizgisidir: eşlenmemiş
    araçlarda capability hedefi yalnızca ilk sözcüğü taşır — insan boru
    zincirini göremeden onaylamamalı (kör onay kapanışı).
    """

    tool: str
    capability: Capability
    rule_id: str
    reason: str
    risk: int
    channel: ApprovalChannel
    command: str | None = None


@dataclass(frozen=True)
class ApprovalResolution:
    """Kanalın cevabı: kim, ne dedi.

    `by`: "user" (insan cevapladı), "timeout" (süre doldu), "channel-error"
    (kanal kullanılamadı: tty yok/kapandı). approved, kanal yanıtının
    kendisidir; nihai kararın politika değerine bağlanması çekirdekte.
    """

    approved: bool
    by: Literal["user", "timeout", "channel-error"]
    channel: str


class ApprovalHandler:  # noqa: B024 - Protocol yerine açık taban sınıfı
    """Onay kanalı sözleşmesi. `channel` kanalın adıdır; yönlendirme buna
    göre yapılır (kuralın istediği kanal yoksa fail-closed deny)."""

    channel: str = "cli"

    def resolve(
        self, request: ApprovalRequest, *, timeout_seconds: float
    ) -> ApprovalResolution:
        raise NotImplementedError


class CliApprovalHandler(ApprovalHandler):
    """İnsana /dev/tty üzerinden sorar: y/N, seçmeli süre sınırı.

    Akışlar enjekte edilebilir: birim testleri StringIO ile çalışır.
    Süre sınırı yalnızca seçilebilir (fileno'lu) akışta uygulanır; StringIO
    testlerinde cevap anında hazır olduğundan bekleme oluşmaz.
    """

    channel = "cli"

    def __init__(
        self,
        *,
        input: TextIO | None = None,
        output: TextIO | None = None,
        tty_path: str = DEFAULT_TTY_PATH,
    ) -> None:
        if input is None or output is None:
            # Eksik akış tty'den tamamlanır: borulu stdio çalıştırmasında
            # proxy'nin kendi stdin/stdout'u protokole aittir, insan
            # doğrudan terminalden konuşur. tty yoksa OSError yükselir;
            # çağıran (open_cli_approval_handler) fail-closed düşer.
            tty = open(tty_path, "r+", encoding="utf-8")  # noqa: SIM115
            input = input if input is not None else tty
            output = output if output is not None else tty
        self.input = input
        self.output = output

    def resolve(
        self, request: ApprovalRequest, *, timeout_seconds: float
    ) -> ApprovalResolution:
        try:
            self._prompt(request, timeout_seconds)
            line = self._read_line(timeout_seconds)
        except TimeoutError:
            return ApprovalResolution(approved=False, by="timeout", channel=self.channel)
        except (OSError, ValueError):
            return ApprovalResolution(approved=False, by="channel-error", channel=self.channel)
        if line is None:  # EOF: insan yok ya da kanal kapandı
            return ApprovalResolution(approved=False, by="channel-error", channel=self.channel)
        # Boş/boşluk cevabı ret sayılır (fail-closed): belirsizlik izin vermez.
        approved = line.strip().lower() in _APPROVED_ANSWERS
        return ApprovalResolution(approved=approved, by="user", channel=self.channel)

    def _prompt(self, request: ApprovalRequest, timeout_seconds: float) -> None:
        lines = [
            "AgentGate onay gerektiriyor:",
            "  araç: "
            f"{_sanitize_prompt_field(request.tool)}"
            f" ({request.capability.kind} {_sanitize_prompt_field(request.capability.target)})",
        ]
        if request.command:
            shown = request.command[:_COMMAND_PROMPT_MAX]
            if len(request.command) > _COMMAND_PROMPT_MAX:
                shown += "... (kırpıldı)"
            lines.append(f"  komut: {_sanitize_prompt_field(shown)}")
        lines.append(f"  kural: {request.rule_id} — {request.reason}")
        lines.append(f"Onaylıyor musunuz? (y/N, {timeout_seconds:.0f} sn): ")
        self.output.write("\n".join(lines))
        self.output.flush()

    def _read_line(self, timeout_seconds: float) -> str | None:
        if self._selectable():
            deadline = time.monotonic() + timeout_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                ready, _, _ = select.select([self.input], [], [], remaining)
                if not ready:
                    raise TimeoutError
                # Bilinen sınır: select yalnızca verinin geldiğini doğrular;
                # kısmi satır gönderen taraf readline'ı bloklayabilir.
                return self.input.readline() or None
        return self.input.readline() or None

    def _selectable(self) -> bool:
        try:
            self.input.fileno()
        except (OSError, ValueError, AttributeError):
            return False
        return True


class RecordingApprovalHandler(ApprovalHandler):
    """Test/otomasyon kanalı: önceden verilmiş çözümlemeleri sırayla oynatır.

    Soruları da kaydeder — istek içeriği (kanal, kural, araç) böyle
    doğrulanır. Çözümleme listesi boşalırsa son bir hata çözümlemesi döner
    (fail-closed: testler sessizce geçmesin). `channel` varsayılanı 'cli'
    olduğundan cli isteyen kurallarla yönlendirme eşleşir; başka kanal
    davranışı sınanmak istenirse parametreyle değiştirilir.
    """

    def __init__(
        self, resolutions: Sequence[ApprovalResolution], *, channel: str = "cli"
    ) -> None:
        self.resolutions = list(resolutions)
        self.channel = channel
        self.requests: list[ApprovalRequest] = []
        self._index = 0

    def resolve(
        self, request: ApprovalRequest, *, timeout_seconds: float
    ) -> ApprovalResolution:
        self.requests.append(request)
        if self._index >= len(self.resolutions):
            return ApprovalResolution(
                approved=False, by="channel-error", channel=self.channel
            )
        resolution = self.resolutions[self._index]
        self._index += 1
        return resolution


def open_cli_approval_handler(
    *, tty_path: str = DEFAULT_TTY_PATH
) -> CliApprovalHandler | None:
    """/dev/tty açılabiliyorsa CLI onay kanalı döner; yoksa None.

    None, ProxyCore'ta 'kanal yapılandırılmamış' anlamına gelir: approve
    çağrıları -32002 ile reddedilir (mevcut davranış) — bu, sessiz bir
    hata değil, bilinçli fail-closed düşüştür.
    """
    try:
        return CliApprovalHandler(tty_path=tty_path)
    except OSError:
        return None
