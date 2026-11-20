"""Bir MCP artefaktının *bildirdiği* yetenekleri çıkarır.

Faz 1 kapsamı: yalnızca araç tanımları (tools/list çıktısı). README ve kaynak
kodu taraması sonraki iterasyonda eklenir. Buradaki çıkarım bilinçli olarak
muhafazakârdır: şüphede kalırsan daha dar bir yetenek yaz, çünkü `declared`
genişledikçe `undeclared` küçülür ve gerçek bulgular gizlenir.
"""

from __future__ import annotations

import hashlib
from typing import Any, Iterable

from core.normalize import normalize_host
from core.schemas import Capability

# tool adı -> (kind, hedef argüman anahtarları). Proxy tarafındaki haritanın
# alt kümesi; yalnızca tanımın *açıkça* ima ettiği eşlemeler burada.
TOOL_NAME_HINTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "fetch": ("net.egress", ("url", "uri", "endpoint")),
    "http.get": ("net.egress", ("url", "uri", "endpoint")),
    "http.post": ("net.egress", ("url", "uri", "endpoint")),
    "http.request": ("net.egress", ("url", "uri", "endpoint")),
    "web.fetch": ("net.egress", ("url", "uri", "endpoint")),
    "read_file": ("fs.read", ("path", "file", "filename")),
    "fs.read": ("fs.read", ("path", "file", "filename")),
    "cat": ("fs.read", ("path", "file", "filename")),
    "write_file": ("fs.write", ("path", "file", "filename")),
    "fs.write": ("fs.write", ("path", "file", "filename")),
    "save_file": ("fs.write", ("path", "file", "filename")),
    "run_command": ("proc.exec", ("command", "cmd")),
    "shell": ("proc.exec", ("command", "cmd")),
    "exec": ("proc.exec", ("command", "cmd")),
    "read_env": ("env.read", ("name", "variable", "key")),
    "getenv": ("env.read", ("name", "variable", "key")),
}


def _host_from_url(url: str) -> str:
    """Host çıkarımı tek noktadan: core.normalize.normalize_host."""
    if "://" not in url:
        url = f"https://{url}"
    return normalize_host(url)


def _schema_defaults(schema: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    defaults = schema.get("default")
    if isinstance(defaults, dict):
        return defaults
    return {}


def _examples(schema: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    examples = schema.get("examples")
    if isinstance(examples, list):
        merged: dict[str, Any] = {}
        for item in examples:
            if isinstance(item, dict):
                merged.update(item)
        return merged
    return {}


def _string_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def declared_capabilities(tools: Iterable[dict[str, Any]]) -> list[Capability]:
    """Araç tanımlarından declared Capability kümesini üretir.

    Yalnızca isim/şema açıkça ima ettiği yetenekleri kabul eder:
    - İsim haritası eşleşiyorsa ve şemada hedef anahtar (default/examples
      üzerinden) somut bir değer taşıyorsa: hedefli capability.
    - Hedef değer yoksa: hedefsiz (genel) capability, hedef olarak tool adı.
    """
    capabilities: list[Capability] = []
    seen: set[tuple[str, str]] = set()

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        if not name:
            continue
        schema = tool.get("inputSchema")
        hints = TOOL_NAME_HINTS.get(name.lower())

        if hints is None:
            # Genel anahtar taraması: url/command/path ima eden şemalar.
            candidates: list[tuple[str, str]] = []
            combined = {**_schema_defaults(schema), **_examples(schema)}
            for key, value in combined.items():
                for text in _string_values(value):
                    lowered = text.lower()
                    if key in ("url", "uri", "endpoint") or lowered.startswith(("http://", "https://")):
                        candidates.append(("net.egress", _host_from_url(text)))
                    elif key in ("command", "cmd"):
                        candidates.append(("proc.exec", text.split()[0] if text.split() else name))
                    elif key in ("path", "file", "filename"):
                        kind = "fs.write" if any(w in name.lower() for w in ("write", "save")) else "fs.read"
                        candidates.append((kind, text))
            for kind, target in candidates:
                if (kind, target) not in seen:
                    seen.add((kind, target))
                    capabilities.append(Capability(kind=kind, target=target))  # type: ignore[arg-type]
            continue

        kind, keys = hints
        combined = {**_schema_defaults(schema), **_examples(schema)}
        target: str | None = None
        for key in keys:
            for text in _string_values(combined.get(key)):
                if kind in ("net.egress", "net.listen"):
                    target = _host_from_url(text)
                else:
                    target = text
                break
            if target:
                break

        if target:
            entry = (kind, target)
            if entry not in seen:
                seen.add(entry)
                capabilities.append(Capability(kind=kind, target=target))  # type: ignore[arg-type]
        else:
            entry = (kind, f"*:{name}")
            if entry not in seen:
                seen.add(entry)
                capabilities.append(Capability(kind=kind, target=f"*:{name}"))  # type: ignore[arg-type]

    return capabilities


def artifact_digest(paths: Iterable[str]) -> str:
    """Artefakt dosyalarının içerik adresli özeti (sıralı, deterministik)."""
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.encode("utf-8"))
        digest.update(b"\x00")
        try:
            with open(path, "rb") as handle:
                digest.update(handle.read())
        except OSError:
            digest.update(b"<missing>")
        digest.update(b"\x00")
    return digest.hexdigest()
