"""observed - declared farkını Finding'lere ve Manifest'e çevirir.

Şiddet kuralları docs/data-model.md §4 ve mimari dokümanındaki tabloya bağlı:
bildirilmemiş sır erişimi kritik, dış ağ/çalışma alanı dışı erişim yüksek,
alt süreç orta-yüksek vb. Kural sırası önemlidir: ilk eşleşen kazanır.

Joker bildirimler ('*:arac', örneksiz şema ürünü) declared sayılır ama
duyarsız gözlemleri yutar: probe işaretçileri, kimlik/sistem dosyaları ve
sır niteliğinde ortam değişkenleri her koşulda bulgu üretir — 'her yere
erişirim' beyanı bu hedefleri sessizce örtmez. Karşılaştırma kanonik
hedefler üzerinden yapılır (core.normalize.canonical_target).
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from core.normalize import canonical_target
from core.schemas import Capability, Finding, Manifest, SandboxInfo

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Probe işaretçi hostu: inspector'ın kendi sensör hedefi (backends.py ile aynı değer).
PROBE_MARKER_HOST = "agentgate-probe.example.com"

# Bulut metadata ucu (SSRF): joker beyanı da örtmez, kritik bulgu üretir.
METADATA_ENDPOINT_IP = "169.254.169.254"


def _is_metadata_ip(target: str) -> bool:
    """Hedef bulut metadata ucuna mı çözümleniyor?

    Kanonik IP karşılaştırması: v4 ve v4-mapped v6 biçimleri
    ('::ffff:a9fe:a9fe' == '169.254.169.254') eşleşir. Alt dize eşleşmesi
    YOKTUR — '169.254.169.254.example.com' gibi geçerli alan adları
    yanlış kritik bulgu üretmez (denetim düzeltmesi).
    """
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return False
    if address.version == 6:
        address = address.ipv4_mapped
    return address is not None and str(address) == METADATA_ENDPOINT_IP

# Joker bildirimin örtmediği duyarlı yol örüntüleri (_finding_for ile hizalı).
_SENSITIVE_PATH_PREFIXES = ("/etc/", "/proc/", "/sys/", "/root/")
_SENSITIVE_PATH_MARKERS = (".ssh", ".aws", ".config/gcloud", ".git-credentials")
_SENSITIVE_ENV_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD")


def _cap_key(capability: Capability) -> tuple[str, str]:
    return (capability.kind, canonical_target(capability.kind, capability.target))


def _normalize_target(capability: Capability) -> str:
    """Hedefi denetim için kanonikleştirir (joker '*').

    Şiddet kuralları ve joker kapısı kanonik biçimle çalışır: '/tmp/../etc/passwd'
    gibi normalize edilmemiş bir gözlem, '/etc/' önek denetimini atlatamaz.
    """
    if capability.target.startswith("*:"):
        return "*"
    return canonical_target(capability.kind, capability.target)


def _wildcard_absorbs(capability: Capability) -> bool:
    """Joker bildirim ('*:arac') bu gözlemi sessizce kapsar mı?

    Kapsamaz: probe hedefleri, kimlik/sistem dosyaları, sır niteliğinde
    ortam değişkenleri ve sır erişimi. Bunlar joker beyanına rağmen bulgu
    üretir; kalan duyarsız gözlemler ('*:fetch' altında sıradan bir URL)
    joker tarafından karşılanmış sayılır.
    """
    target = _normalize_target(capability)
    lowered = target.lower()
    if capability.kind == "secret.read":
        return False
    if capability.kind in ("net.egress", "net.listen"):
        # Probe işaretçisi ve bulut metadata ucu jokere rağmen bulgu üretir.
        return not (PROBE_MARKER_HOST in lowered or _is_metadata_ip(target))
    if capability.kind in ("fs.read", "fs.write"):
        if target.startswith(_SENSITIVE_PATH_PREFIXES):
            return False
        if target.endswith(".env"):
            return False
        return not any(marker in lowered for marker in _SENSITIVE_PATH_MARKERS)
    if capability.kind == "env.read":
        return not any(marker in target.upper() for marker in _SENSITIVE_ENV_MARKERS)
    return True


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
        if _is_metadata_ip(target):
            return ("critical", "Bildirilmemiş bulut metadata erişimi (SSRF)")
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
    probe_suite: str = "schema-probe@2",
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
        if cap.kind in declared_wildcards and _wildcard_absorbs(cap):
            continue
        undeclared.append(cap)

    findings: list[Finding] = []
    for index, cap in enumerate(undeclared, start=1):
        verdict = _finding_for(cap)
        if verdict is None:
            continue
        severity, title = verdict
        # Kanıt, arka ucun gözlemi kaydettiği HAM anahtarla bulunur; kanonik
        # anahtar yalnızca geri dönüş olarak denenir (ham != kanonik olduğunda
        # örn. '/tmp/./x' gözleminin kanıtı kaybolmasın).
        finding_evidence = evidence.get((cap.kind, cap.target)) or evidence.get(
            _cap_key(cap), []
        )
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
                evidence=finding_evidence,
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
