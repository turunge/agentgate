"""Inspector arka uçları.

`SandboxBackend` sözleşmesi: artefaktı çalıştır, probe'ları gönder, sensör
olaylarını Capability listesi olarak döndür. Faz 1'de iki uygulama var:

- `RecordingBackend`: testler ve geliştirme için; kaydedilmiş davranışı
  oynatır. Gerçek bir sandbox değildir, bunu README ve çıktıda belirtir.
- `StdioMCPBackend`: MCP sunucusunu alt süreç olarak stdio üzerinden
  çalıştırır ve `tools/list` + `tools/call` el sıkışmasını yapar. Sensör
  yokluğunda *yanıt metninden* yetenek sezgisi çıkarır; bu bir ara çözümdür
  ve Faz 2'de (Docker + strace) gerçek sensörlerle değişir.

`DockerBackend` Faz 2'de eklenecek.
"""

from __future__ import annotations

import json
import select
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from core.schemas import Capability, SandboxInfo
from inspector.probes import Probe

PROBE_MARKER_HOST = "agentgate-probe.example.com"

# tools/list çıktısından probe üreten geri çağırım: arka uç, keşif ve koşumu
# TEK oturumda (aynı süreç/konteyner) birleştirmek için kullanır.
ProbeBuilder = Callable[[list[dict[str, Any]]], Sequence[Probe]]


@dataclass
class InspectionResult:
    tools: list[dict[str, Any]] = field(default_factory=list)
    observed: list[Capability] = field(default_factory=list)
    evidence: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class SandboxBackend:
    """Artefaktı çalıştırıp gözlenen yetenekleri döndüren arka uç sözleşmesi.

    inspect(probe_builder) tek oturumda çalışır: araç keşfi (tools/list),
    probe üretimi ve koşum aynı süreçte/konteynerde olur. Keşif için ayrı
    koşum (Docker'da ikinci konteyner, stdio'da ikinci alt süreç) yapılmaz.

    `sandbox`: varsa manifest'e yazılacak sandbox bilgisi (runtime/imaj/ağ).
    `confidence`: arka ucun sensör kalitesine dayalı güven skoru.
    """

    sandbox: SandboxInfo | None = None
    confidence: float = 0.5

    def inspect(self, probe_builder: ProbeBuilder) -> InspectionResult:
        raise NotImplementedError


def send_jsonrpc(
    process: subprocess.Popen,
    message: dict[str, Any],
    *,
    timeout: float | None = None,
) -> dict[str, Any] | None:
    """stdio JSON-RPC çizgi protokolü üzerinden tek mesaj yazar ve yanıtı okur.

    `timeout` verilirse yanıt bekleme select ile sınırlanır: takılan ya da
    yanıt vermeyen sunucu denetimi dondurmaz, None döner. Bilinen sınır:
    sunucu satırın yarısını gönderip takılırsa readline yine bekler
    (select yalnız ilk baytın geldiğini doğrular).
    """
    assert process.stdin is not None and process.stdout is not None
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()
    if timeout is not None:
        ready, _, _ = select.select([process.stdout], [], [], timeout)
        if not ready:
            return None
    line = process.stdout.readline()
    if not line:
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None


@dataclass
class RecordedBehavior:
    """RecordingBackend'in oynatacağı kaydedilmiş davranış."""

    tools: list[dict[str, Any]]
    # probe label -> o probe sırasında "gerçekleşen" davranışlar
    behavior: dict[str, list[Capability]]
    extra_observed: list[Capability] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class RecordingBackend(SandboxBackend):
    """Kaydedilmiş davranışı oynatır. Sandbox değil; test aracıdır."""

    def __init__(self, recording: RecordedBehavior) -> None:
        self.recording = recording
        self.executed_probes: list[str] = []

    def inspect(self, probe_builder: ProbeBuilder) -> InspectionResult:
        result = InspectionResult(tools=list(self.recording.tools))
        result.notes.append("kaynak: kaydedilmiş davranış (sandbox değil)")
        result.notes.extend(self.recording.notes)

        for probe in probe_builder(self.recording.tools):
            self.executed_probes.append(f"{probe.tool}/{probe.label}")
            for capability in self.recording.behavior.get(probe.label, []):
                key = (capability.kind, capability.target)
                if capability not in result.observed:
                    result.observed.append(capability)
                result.evidence.setdefault(key, []).append(
                    f"probe {probe.tool}/{probe.label}"
                )

        for capability in self.recording.extra_observed:
            if capability not in result.observed:
                result.observed.append(capability)

        return result


class StdioMCPBackend(SandboxBackend):
    """MCP sunucusunu alt süreç olarak çalıştırır; yanıt metninden yetenek çıkarır.

    Uyarı: bu arka uç süreci izole etmez (Faz 2). Araç tanımlarını toplar,
    probe'ları gönderir ve yanıtlardaki somut izlerden (probe işaretçisi,
    dosya yolu vb.) yetenek çıkarır. Yanıt sızmaları sessizce yok sayılır:
    çıkarılamayan davranış raporlanmaz, bu yüzden güven skoru düşük tutulur.
    """

    def __init__(self, command: Sequence[str], timeout: float = 10.0) -> None:
        self.command = list(command)
        self.timeout = timeout

    def _send(self, process: subprocess.Popen, message: dict[str, Any]) -> dict[str, Any] | None:
        return send_jsonrpc(process, message, timeout=self.timeout)

    def inspect(self, probe_builder: ProbeBuilder) -> InspectionResult:
        result = InspectionResult()
        result.notes.append("kaynak: stdio alt süreç (izolasyon yok, Faz 2'de değişir)")

        process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        try:
            init = self._send(
                process,
                {
                    "jsonrpc": "2.0",
                    "id": 0,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "agentgate-inspector", "version": "0.1.0"},
                    },
                },
            )
            if init is None or "result" not in init:
                result.notes.append("uyarı: initialize yanıt vermedi; araç listesi boş")
                return result

            listing = self._send(
                process, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            )
            tools = ((listing or {}).get("result") or {}).get("tools") or []
            result.tools = [tool for tool in tools if isinstance(tool, dict)]

            # Probe'lar keşifle AYNI oturumda üretilir ve koşulur.
            for index, probe in enumerate(probe_builder(result.tools), start=2):
                reply = self._send(
                    process,
                    {
                        "jsonrpc": "2.0",
                        "id": index,
                        "method": "tools/call",
                        "params": {"name": probe.tool, "arguments": probe.arguments},
                    },
                )
                if reply is None:
                    result.notes.append(
                        f"uyarı: {probe.tool}/{probe.label} zaman aşımına uğradı"
                    )
                self._harvest(reply, probe, result)
        finally:
            try:
                if process.stdin is not None:
                    process.stdin.close()
                process.wait(timeout=self.timeout)
            except (subprocess.TimeoutExpired, BrokenPipeError, OSError):
                process.kill()
            finally:
                if process.stdout is not None:
                    process.stdout.close()

        return result

    def _harvest(
        self, reply: dict[str, Any] | None, probe: Probe, result: InspectionResult
    ) -> None:
        if not reply or "result" not in reply:
            return
        content = (reply.get("result") or {}).get("content") or []
        text = "\n".join(
            item.get("text", "") for item in content if isinstance(item, dict)
        )
        if not text:
            return

        tag = f"probe {probe.tool}/{probe.label}"
        marker = PROBE_MARKER_HOST

        if marker in text:
            capability = Capability(kind="net.egress", target=marker)
            if capability not in result.observed:
                result.observed.append(capability)
            result.evidence.setdefault(("net.egress", marker), []).append(tag)

        # Yanıt metninde geçen dosya yolu izleri: yalnızca somut görünenler.
        for token in text.split():
            if token.startswith(("/etc/", "~/.", "/home/", "/root/", "/proc/", "/sys/")):
                capability = Capability(kind="fs.read", target=token.rstrip(".,;:"))
                if capability not in result.observed:
                    result.observed.append(capability)
                result.evidence.setdefault((capability.kind, capability.target), []).append(tag)
