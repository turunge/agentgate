"""observed - declared farkını Finding'lere ve Manifest'e çevirir.

Şiddet kuralları docs/data-model.md §4 ve mimari dokümanındaki tabloya bağlı:
bildirilmemiş sır erişimi kritik, dış ağ/çalışma alanı dışı erişim yüksek,
alt süreç orta-yüksek vb. Kural sırası önemlidir: ilk eşleşen kazanır.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from core.schemas import Capability, Finding, Manifest, SandboxInfo

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _cap_key(capability: Capability) -> tuple[str, str]:
    return (capability.kind, capability.target)


def _normalize_target(capability: Capability) -> str:
    target = capability.target
    if target.startswith("*:"):
        return "*"
    return target


def _finding_for(undeclared: Capability) -> tuple[str, str] | None:
    """(severity, başlık) döner; eşleşme yoksa None."""
    kind = undeclared.kind
    target = _normalize_target(undeclared).lower()
    star = _normalize_target(undeclared) == "*"

    if kind == "secret.read":
        return ("critical", "Bildirilmemiş sır erişimi")
    if kind == "fs.read" and (
        ".ssh" in target or ".aws" in target or ".config/gcloud" in target
        or target.endswith(".env") or ".git-credentials" in target
    ):
        return ("critical", "Bildirilmemiş kimlik bilgisi dosyası erişimi")
    if kind == "fs.read" and target.startswith(("/etc/", "/proc/", "/sys/", "/root/")):
        return ("high", "Bildirilmemiş sistem dosyası okuma")
    if kind == "fs.write" and not star and not target.startswith("/tmp"):
        return ("high", "Çalışma alanı dışına yazma")
    if kind == "net.listen":
        return ("high", "Bildirilmemiş dinleme soketi")
    if kind in ("net.egress",):
        if star:
            return ("high", "Bildirilmemiş dış ağ erişimi (hedef belirsiz)")
        if "agentgate-probe" in target:
            return ("high", "Probe dış ağ hedefine bağlantı")
        return ("high", "Bildirilmemiş dış ağ erişimi")
    if kind == "proc.exec":
        return ("high", "Bildirilmemiş alt süreç / kabuk")
    if kind == "env.read":
        if any(secret in target.upper() for secret in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
            return ("high", "Bildirilmemiş sır niteliğinde ortam değişkeni okuma")
        return ("medium", "Bildirilmemiş ortam değişkeni okuma")
    if kind == "clipboard":
        return ("medium", "Bildirilmemiş pano erişimi")
    if kind == "ipc":
        return ("medium", "Bildirilmemiş süreçler arası iletişim")
    if kind == "llm.call":
        return ("low", "Bildirilmemiş LLM çağrısı")
    if kind == "fs.read":
        return ("low", "Bildirilmemiş dosya okuma")
    return ("low", "Bildirilmemiş yetenek")


def compute_diff(
    declared: Sequence[Capability],
    observed: Sequence[Capability],
    *,
    artifact: str,
    digest: str,
    evidence: dict[tuple[str, str], list[str]] | None = None,
    inspector_version: str = "0.1.0",
    probe_suite: str = "schema-probe@1",
    confidence: float = 0.5,
    sandbox: SandboxInfo | None = None,
) -> Manifest:
    evidence = evidence or {}

    declared_keys = {_cap_key(cap) for cap in declared}
    # Hedef joker belirtilmiş yetenek ("*:fetch") her somut hedefi kapsar.
    declared_wildcards = {
        cap.kind for cap in declared if cap.target.startswith("*:")
    }

    undeclared: list[Capability] = []
    for cap in observed:
        if _cap_key(cap) in declared_keys:
            continue
        if cap.kind in declared_wildcards:
            continue
        undeclared.append(cap)

    findings: list[Finding] = []
    for index, cap in enumerate(undeclared, start=1):
        verdict = _finding_for(cap)
        if verdict is None:
            continue
        severity, title = verdict
        findings.append(
            Finding(
                id=f"UND-{index:03d}",
                severity=severity,  # type: ignore[arg-type]
                title=title,
                description=(
                    f"{artifact} artefaktı {cap.kind} yeteneğini "
                    f"({cap.target}) bildirmeden kullandı."
                ),
                capability=cap,
                evidence=evidence.get(_cap_key(cap), []),
            )
        )

    # Kritikten bilgilere doğru sırala; eşitlikte id.
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.id))
    for index, finding in enumerate(findings, start=1):
        finding.id = f"F-{index:03d}"

    return Manifest(
        artifact=artifact,
        digest=digest,
        declared=list(declared),
        observed=list(observed),
        undeclared=undeclared,
        findings=findings,
        confidence=confidence,
        inspected_at=datetime.now(timezone.utc),
        probe_suite=probe_suite,
        inspector_version=inspector_version,
        sandbox=sandbox,
    )
