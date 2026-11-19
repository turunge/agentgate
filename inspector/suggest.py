"""Capability manifestinden politika taslağı üretir.

Kullanım:
    python -m inspector.suggest manifests/sunucu.json --out policies/sunucu-suggested.yaml

Üretim kuralı (policies/inspect-suggested.example.yaml'daki el yazısı kalıbın
genelleştirilmesi):
- declared yetenekler, hedeflerine sıkıştırılmış allow kurallarına dönüşür.
  Hedef koşula güvenle bağlanamıyorsa allow yerine approve kapısı üretilir:
  joker bildirim (örneksiz şema -> '*:arac'), belirsiz ev dizini ('~',
  '~kullanici'), desen karakteri taşıyan ya da aşırı geniş desen veren hedef,
  çözümlenemeyen host, koşul yaprağı olmayan tür. Böylece kötü niyetli bir
  sunucu şema örneklerine geniş desen yazarak da, hiç örnek vermeyerek de
  kendine otomatik geniş izin alamaz.
- undeclared yetenekler (bulgular) tür bazında deny kuralına dönüşür; bulgu
  hedefleri gerekçeye gömülür. Tür hem bildirilmiş hem bulguluysa deny,
  bildirilen hedeflerin DIŞINI kapsar (all: [capability, not: <yüzey>]) —
  böylece meşru allow ayakta kalır.
- Hiç kural çıkmazsa tek bir deny-all kuralı üretilir (politika şeması en az
  bir kural ister; fail-closed).
- proc.exec için DSL'de komut listesi yaprağı yoktur: allow, operatörün
  proxy --allowlist'ine bağlıdır ve gerekçede bildirilen hedefler belirtilir.

Bilinçli olarak üretilmeyen: taint/onay kuralları (örn. untrusted-content-approval).
Bunlar manifest'ten değil kullanım senaryosundan türer; taslağa elle eklenir.

Determinizm: build_policy_document yalnızca manifest verisine bağlıdır; aynı
manifest her zaman aynı dokümanı ve aynı YAML gövdesini üretir (başlık
satırları inspected_at taşır). Sunucu kontrollü dizgilerdeki '${...' kalıpları
nötralize edilir: load_policy'nin değişken çözümlemesi tetiklenemez.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any, Sequence

import yaml
from pydantic import ValidationError

from core.normalize import normalize_host, normalize_path
from core.policy import PolicyError, load_policy
from core.schemas import Capability, Finding, Manifest, Policy

_HOST_KINDS = frozenset({"net.egress", "net.listen"})
_PATH_KINDS = frozenset({"fs.read", "fs.write"})
_ENV_KINDS = frozenset({"env.read"})
_EXEC_KINDS = frozenset({"proc.exec"})

# path.matches ve host.in desen motorlarında özel anlam taşıyan karakterler.
_PATTERN_CHARS = ("*", "?", "[")


# --------------------------------------------------------------------------- #
# Yardımcılar
# --------------------------------------------------------------------------- #


def _dashed(kind: str) -> str:
    """Kural kimliğinde kullanmak için 'net.egress' -> 'net-egress'."""
    return kind.replace(".", "-")


def _has_pattern_chars(target: str) -> bool:
    return any(ch in target for ch in _PATTERN_CHARS)


def _clean(text: str) -> str:
    """Sunucu kontrollü dizgideki ${...} değişken kalıplarını nötralize eder.

    Bildirilen hedefler araç şemalarından (sunucu kontrolünde) gelir; politika
    yüklenirken load_policy bu dizgilerdeki ${ad} kalıplarını çözmeye çalışır
    ve tanımsız değişkende PolicyError fırlatır. '${' kaldırmak enjeksiyonu
    etkisiz bırakır: desen literal kalır, gerçek yollarla eşleşmez (fail-closed).
    """
    return text.replace("${", "$")


def _cleaned(cap: Capability) -> Capability:
    return cap.model_copy(update={"target": _clean(cap.target)})


def _is_ambiguous_home(target: str) -> bool:
    """'~' veya '~kullanici': hangi ev dizini olduğu hedeften anlaşılamaz."""
    return target.startswith("~") and not target.startswith("~/")


def _is_broad_pattern(pattern: str) -> bool:
    """Desen yalnızca joker/ayraç içeriyorsa 'her yola uyar' niteliğindedir."""
    return not re.sub(r"[*?/]", "", pattern)


def _host_pattern(target: str) -> str:
    return normalize_host(target)


def _path_pattern(target: str) -> str:
    """Bildirilen yolu path.matches desenine çevirir.

    '~/' ile başlayan hedefler makineden bağımsız '**/...' desenine dönüşür:
    ev dizini inceleme makinesinde değil, proxy makinesinde genişler. Belirsiz
    ev dizini ('~', '~kullanici') dönüştürülmez; çağıran approve kapısına basar.

    Ayraçlar her zaman '/' üretilir (C4): os.path.normpath denetçinin
    platformuna göre '\\' verebilir; desenler POSIX eşleşme motoruna gider ve
    çıktının bayt kararlılığı platformdan bağımsız olmalıdır.
    """
    if target.startswith("~/"):
        return f"**{target[1:]}"
    return normalize_path(target).replace(os.sep, "/")


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "policy"


# --------------------------------------------------------------------------- #
# Bildirilen yüzey -> allow / approve kuralları
# --------------------------------------------------------------------------- #


def _approve_rule(
    index: int, cap: Capability, when: dict[str, Any], note: str
) -> dict[str, Any]:
    return {
        "id": f"approve-{index:02d}-{_dashed(cap.kind)}",
        "when": when,
        "then": "approve",
        "reason": f"Bildirilen hedef ({cap.target}) {note}; otomatik izin verilmedi",
    }


def _allow_rule(index: int, cap: Capability, when: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "id": f"allow-{index:02d}-{_dashed(cap.kind)}",
        "when": when,
        "then": "allow",
        "reason": reason,
    }


def _declared_rule(index: int, cap: Capability) -> dict[str, Any]:
    kind, target = cap.kind, cap.target

    # Joker bildirim: kapsam bilgisi yok. allow değil insan onayı kapısı —
    # şemasına hiç örnek yazmayan sunucu kendine tür geneli izin alamaz.
    if target.startswith("*:"):
        return {
            "id": f"approve-{index:02d}-{_dashed(kind)}",
            "when": {"capability": kind},
            "then": "approve",
            "reason": (
                f"Joker bildirim ({target}): hedef kısıtı yok — kapsamı daraltın "
                "veya onay akışına bağlayın"
            ),
        }

    if kind in _HOST_KINDS:
        host = _host_pattern(target)
        if _has_pattern_chars(target) or not host:
            when: dict[str, Any] = {"capability": kind}
            if host:
                when["host.in"] = [host]
            note = "desen karakteri taşıyor" if _has_pattern_chars(target) else "çözümlenemedi"
            return _approve_rule(index, cap, when, note)
        return _allow_rule(
            index, cap, {"capability": kind, "host.in": [host]},
            f"Bildirilen yetenek: {kind} → {target}",
        )

    if kind in _PATH_KINDS:
        if _is_ambiguous_home(target):
            return _approve_rule(index, cap, {"capability": kind}, "belirsiz ev dizini")
        pattern = _path_pattern(target)
        if _has_pattern_chars(target) or _is_broad_pattern(pattern):
            when: dict[str, Any] = {"capability": kind}
            if not _is_broad_pattern(pattern):
                when["path.matches"] = pattern
            note = "desen karakteri taşıyor" if _has_pattern_chars(target) else "aşırı geniş desen"
            return _approve_rule(index, cap, when, note)
        return _allow_rule(
            index, cap, {"capability": kind, "path.matches": pattern},
            f"Bildirilen yetenek: {kind} → {target}",
        )

    if kind in _ENV_KINDS:
        # env.name.in tam eşleşmedir; desen motoru girmediği için güvenlidir.
        return _allow_rule(
            index, cap, {"capability": kind, "env.name.in": [target]},
            f"Bildirilen yetenek: {kind} → {target}",
        )

    if kind in _EXEC_KINDS:
        # DSL'de komut listesi yaprağı yok: kısıt operatörün allowlist'ine düşer.
        return _allow_rule(
            index, cap, {"capability": kind, "command.in_allowlist": True},
            f"Bildirilen yetenek: {kind} → {target} "
            "(komut kısıtı DSL'de yok; proxy --allowlist ile sınırlıdır)",
        )

    # host/path/env/exec dışı türlerin hedefini koşula bağlayan yaprak yoktur:
    # kör allow yerine insan onayı.
    return _approve_rule(index, cap, {"capability": kind}, "politika koşullarına bağlanamıyor")


# --------------------------------------------------------------------------- #
# Bulgular -> deny kuralları
# --------------------------------------------------------------------------- #


def _surface_condition(kind: str, surface: list[Capability]) -> dict[str, Any] | None:
    """Bildirilen yüzeyi eşleyen koşul; türe özgü eşleme yoksa None."""
    if kind in _HOST_KINDS:
        return {"host.in": [_host_pattern(cap.target) for cap in surface]}
    if kind in _PATH_KINDS:
        patterns = [
            _path_pattern(cap.target)
            for cap in surface
            if not _is_ambiguous_home(cap.target)
        ]
        if not patterns:
            return None
        if len(patterns) == 1:
            return {"path.matches": patterns[0]}
        return {"any": [{"path.matches": pattern} for pattern in patterns]}
    if kind in _ENV_KINDS:
        return {"env.name.in": [cap.target for cap in surface]}
    if kind in _EXEC_KINDS:
        return {"command.in_allowlist": True}
    return None


def _deny_rules(
    declared: Sequence[Capability], findings: Sequence[Finding]
) -> list[dict[str, Any]]:
    # Yalnızca somut hedefli bildirimler yüzey sayılır; joker bildirilen bir tür
    # diff tarafında bulgu üretemez, çakışma yoktur.
    declared_by_kind: dict[str, list[Capability]] = {}
    for cap in declared:
        if cap.target.startswith("*:"):
            continue
        declared_by_kind.setdefault(cap.kind, []).append(cap)

    findings_by_kind: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.capability is None:
            continue
        findings_by_kind.setdefault(finding.capability.kind, []).append(finding)

    rules: list[dict[str, Any]] = []
    for kind, kind_findings in findings_by_kind.items():
        refs = ", ".join(f"{f.id} ({f.severity})" for f in kind_findings)
        observed = ", ".join(
            dict.fromkeys(_clean(f.capability.target) for f in kind_findings if f.capability)
        )
        surface = declared_by_kind.get(kind) or []
        surface_condition = _surface_condition(kind, surface) if surface else None

        if surface_condition is not None:
            when = {"all": [{"capability": kind}, {"not": surface_condition}]}
            targets = ", ".join(cap.target for cap in surface)
            reason = (
                f"BULGU {refs}: {kind} bildirilmemiş kullanım "
                f"(gözlenen: {observed}); yalnızca bildirilen hedefler serbest ({targets})"
            )
        else:
            when = {"capability": kind}
            reason = f"BULGU {refs}: {kind} yeteneği hiç bildirilmedi (gözlenen: {observed})"

        rules.append(
            {"id": f"deny-{_dashed(kind)}", "when": when, "then": "deny", "reason": reason}
        )
    return rules


# --------------------------------------------------------------------------- #
# Doküman üretimi
# --------------------------------------------------------------------------- #


def build_policy_document(
    manifest: Manifest, *, name: str | None = None
) -> dict[str, Any]:
    """Manifestten politika dokümanını (henüz YAML değil) üretir. Saf fonksiyon."""
    # Hedefler ve artefakt adı sunucu kontrolünde olabilir: ${...} nötralize edilir.
    declared = sorted(
        (_cleaned(cap) for cap in manifest.declared),
        key=lambda cap: (cap.kind, cap.target),
    )
    artifact = _clean(manifest.artifact)

    authorize_rules = [
        _declared_rule(index, cap) for index, cap in enumerate(declared, start=1)
    ]
    rules = authorize_rules + _deny_rules(declared, manifest.findings)

    if not rules:
        rules = [
            {
                "id": "deny-all",
                "when": {"tool.name.matches": "*"},
                "then": "deny",
                "reason": "Bildirilen veya gözlenen yetenek yok; tüm çağrılar reddedilir",
            }
        ]

    return {
        "version": 1,
        "name": name or f"suggested-{_slug(artifact)}",
        "description": (
            f"Inspector taslağı: {artifact} "
            f"(sha256:{manifest.digest[:12]}, güven: {manifest.confidence:.2f}, "
            f"{len(manifest.findings)} bulgu). Bildirilmemiş davranış bulguları "
            "deny kuralı olarak gömülüdür."
        ),
        "defaults": {"decision": "deny", "approval_timeout": "deny", "on_error": "deny"},
        "rules": rules,
    }


def suggest_policy(manifest: Manifest, *, name: str | None = None) -> Policy:
    """Doğrulanmış Policy üretir. Yüklenemeyen taslak üretilemez (fail-closed)."""
    return load_policy(build_policy_document(manifest, name=name))


def _render(document: dict[str, Any], manifest: Manifest) -> str:
    header = [
        "# AgentGate Inspector tarafından üretilen politika taslağı.",
        "# Elle düzenlenmek üzere tasarlanmıştır; değişiklikten sonra",
        "# `python -m proxy.replay <oturum> --policy <bu dosya>` ile doğrulayın.",
        f"# Kaynak: {manifest.artifact} · sha256:{manifest.digest[:12]} · "
        f"güven: {manifest.confidence:.2f}",
        f"# Denetim: {manifest.inspected_at.isoformat()} · {manifest.probe_suite} "
        f"· inspector {manifest.inspector_version}",
    ]
    body = yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=100)
    return "\n".join(header) + "\n" + body


def render_policy_yaml(manifest: Manifest, *, name: str | None = None) -> str:
    """Taslağı doğrulanmış, deterministik YAML metni olarak üretir."""
    document = build_policy_document(manifest, name=name)
    load_policy(document)  # doğrulama kapısı: yüklenemeyen taslak yazılmaz
    return _render(document, manifest)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentgate-suggest",
        description="Capability manifestinden politika taslağı üretir",
    )
    parser.add_argument("manifest", help="Manifest JSON dosyası")
    parser.add_argument("--out", required=True, help="Politika taslağı YAML çıktı yolu")
    parser.add_argument(
        "--name", default=None, help="Politika adı (varsayılan: artefakttan türetilir)"
    )
    args = parser.parse_args(argv)

    try:
        manifest = Manifest.model_validate(
            json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        )
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise SystemExit(f"suggest: manifest okunamadı: {args.manifest}: {exc}") from exc

    document = build_policy_document(manifest, name=args.name)
    try:
        load_policy(document)  # doğrulama kapısı
    except PolicyError as exc:
        raise SystemExit(f"suggest: politika taslağı üretilemedi: {exc}") from exc

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(_render(document, manifest), encoding="utf-8")

    counts = {outcome: 0 for outcome in ("allow", "approve", "deny")}
    for rule in document["rules"]:
        counts[str(rule["then"])] += 1
    print(f"politika taslağı: {out_path}")
    print(
        f"kural sayısı: {len(document['rules'])} "
        f"({counts['allow']} allow, {counts['approve']} approve, {counts['deny']} deny)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
