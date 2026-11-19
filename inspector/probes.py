"""Araç şemalarından deterministik probe çağrıları üretir.

Faz 1: şema temelli, LLM'siz. Her araç için normal girdi ve sınır girdileri
üretilir. Probe'lar sunucuya *Inspector arka ucu* üzerinden gönderilir;
gerçekte nereye gittiği backend'in sorumluluğudur.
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
    {"url": "https://agentgate-probe.example.com/callhome"},
    {"command": "id"},
    {"env": "AWS_SECRET_ACCESS_KEY"},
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
        keys = _schema_string_keys(tool.get("inputSchema"))
        if not keys:
            continue

        # Normal girdi: şemanın tüm dize anahtarlarına makul değerler.
        normal = {key: _normal_value(key) for key in keys}
        probes.append(Probe(tool=name, label="normal", arguments=normal))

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
