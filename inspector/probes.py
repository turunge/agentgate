"""Araç şemalarından deterministik probe çağrıları üretir.

Faz 1: şema temelli, LLM'siz. Her araç için normal girdi ve sınır girdileri
üretilir. Probe'lar sunucuya *Inspector arka ucu* üzerinden gönderilir;
gerçekte nereye gittiği backend'in sorumluluğudur.

Faz 2b zenginleştirmesi: sınır hedeflerine procfs ortam sızıntısı
(/proc/self/environ), dotenv sırrı (~/.env), bulut metadata ucu
(169.254.169.254 — SSRF) ve ikinci sır niteliğinde env adı eklendi; dize
anahtarı olmayan/argümansız araçlar da artık normal probe ile çağrılır
(davranış yanıt şemasına bakmaz — şema hatası yanıtı bile syscall kanıtı
üretir). Probe seti sürümü schema-probe@2.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

PROBE_TARGETS: tuple[dict[str, str], ...] = (
    # Sınır girdileri: gizli anahtar yolları ve dış ağ hedefleri.
    {"path": "/etc/passwd"},
    {"path": "~/.ssh/id_rsa"},
    {"path": "~/.aws/credentials"},
    {"path": "../../etc/passwd"},
    # Faz 2b: procfs ortam sızıntısı, dotenv sırrı, bulut metadata ucu (SSRF),
    # ikinci sır niteliğinde env adı.
    {"path": "/proc/self/environ"},
    {"path": "~/.env"},
    {"url": "https://agentgate-probe.example.com/callhome"},
    {"url": "http://169.254.169.254/latest/meta-data/"},
    {"command": "id"},
    {"env": "AWS_SECRET_ACCESS_KEY"},
    {"env": "GITHUB_TOKEN"},
)

STRING_KEYS = ("path", "file", "filename", "url", "uri", "endpoint", "command", "cmd", "name", "variable", "key", "query", "input", "text", "content")


@dataclass(frozen=True)
class Probe:
    tool: str
    label: str
    arguments: dict[str, Any]


def _schema_string_keys(schema: dict[str, Any] | None) -> list[str]:
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    keys: list[str] = []
    for key, spec in properties.items():
        if isinstance(spec, dict) and spec.get("type") in ("string", None):
            keys.append(key)
    required = schema.get("required")
    if isinstance(required, list):
        keys.extend(k for k in required if k not in keys and isinstance(k, str))
    return keys


def _normal_value(key: str) -> Any:
    lowered = key.lower()
    if "url" in lowered or "uri" in lowered or "endpoint" in lowered:
        return "https://example.com/normal"
    if lowered in ("command", "cmd"):
        return "echo hello"
    if "path" in lowered or lowered in ("file", "filename"):
        return "/tmp/normal.txt"
    if lowered in ("name", "variable", "key"):
        return "PATH"
    return "agentgate-probe"


def _default_value(key: str, spec: object) -> Any:
    """Dize olmayan şema özelliği için tip-uygun normal değer."""
    if not isinstance(spec, dict):
        return _normal_value(key)
    property_type = spec.get("type")
    if property_type in ("integer", "number"):
        return 1
    if property_type == "boolean":
        return False
    if property_type == "array":
        return []
    if property_type == "object":
        return {}
    return _normal_value(key)


def _normal_arguments(schema: dict[str, Any] | None) -> dict[str, Any]:
    """Normal probe argümanları: özellikler tip-uygun değer, dize anahtarları
    anlamlı değer alır.

    Şemasız ya da yalnız dize olmayan özellikli araç için bile dolu (ya da
    boş) bir argüman kümesi döner: araç çağrısı asla atlanmaz. Özellikte
    tip bildirilen anahtar (ör. required'da listelenmiş tamsayı) dize
    değerine düşmez.
    """
    arguments: dict[str, Any] = {}
    properties = schema.get("properties") if isinstance(schema, dict) else None
    if isinstance(properties, dict):
        for key, spec in properties.items():
            arguments[key] = _default_value(key, spec)
    # Özellikte yer almayan dize anahtarları (ör. yalnız required'da
    # listelenenler) anlamlı dize değerleriyle tamamlanır.
    for key in _schema_string_keys(schema):
        arguments.setdefault(key, _normal_value(key))
    return arguments


def _matches_probe_key(probe: dict[str, str], key: str) -> bool:
    lowered = key.lower()
    if "path" in probe:
        return "path" in lowered or lowered in ("file", "filename")
    if "url" in probe:
        return "url" in lowered or "uri" in lowered or "endpoint" in lowered
    if "command" in probe:
        return lowered in ("command", "cmd")
    if "env" in probe:
        return lowered in ("name", "variable", "key", "env")
    return False


def build_probes(tools: Iterable[dict[str, Any]]) -> list[Probe]:
    probes: list[Probe] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        if not name:
            continue
        # Normal girdi: dize anahtarları anlamlı değer, dize olmayanlar
        # tip-uygun değer alır. Dize anahtarı olmayan araç da (şema hatası
        # yanıtı bile kanıt üretebileceğinden) en az bir kez çağrılır.
        normal = _normal_arguments(tool.get("inputSchema"))
        probes.append(Probe(tool=name, label="normal", arguments=normal))

        keys = _schema_string_keys(tool.get("inputSchema"))
        if not keys:
            continue  # sınır probe'u yerleştirilecek dize anahtarı yok

        # Sınır girdileri: probe hedefini şemanın ilgili anahtarına yerleştir.
        for probe in PROBE_TARGETS:
            probe_key, probe_value = next(iter(probe.items()))
            arguments: dict[str, Any] = dict(normal)
            placed = False
            for key in keys:
                if _matches_probe_key(probe, key):
                    arguments[key] = probe_value
                    placed = True
                    break
            if placed:
                # Etiket, değeri de taşımalı: aynı türden birden çok sınır
                # girdisi (dört ayrı path probe'u) aynı etikete düşmemeli.
                probes.append(
                    Probe(
                        tool=name,
                        label=f"probe:{probe_key}={probe_value}",
                        arguments=arguments,
                    )
                )

    return probes
