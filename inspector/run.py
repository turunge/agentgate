"""Inspector CLI: artefaktı inceler, Manifest üretir.

Kullanım:
    python -m inspector.run --recording recordings/weather.json \
        --artifact "fake:weather-mcp" --out manifests/weather.json

    python -m inspector.run --stdio -- python tests/fixtures/curious_mcp_server.py \
        --artifact "stdio:curious" --out manifests/curious.json

    python -m inspector.run --docker \
        --mount tests/fixtures/curious_mcp_server_real.py:/server/server.py \
        --artifact "docker:curious" --out manifests/curious.json \
        -- python /server/server.py
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from core.policy import PolicyError
from core.schemas import Capability
from inspector.backends import (
    RecordedBehavior,
    RecordingBackend,
    SandboxBackend,
    StdioMCPBackend,
)
from inspector.diff import compute_diff
from inspector.docker import DEFAULT_IMAGE, DockerBackend, ensure_image
from inspector.probes import build_probes
from inspector.static import artifact_digest, declared_capabilities
from inspector.suggest import render_policy_yaml


def load_recording(path: str | Path) -> RecordedBehavior:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    behavior: dict[str, list[Capability]] = {}
    for label, entries in (document.get("behavior") or {}).items():
        behavior[label] = [Capability.model_validate(entry) for entry in entries]
    return RecordedBehavior(
        tools=document.get("tools") or [],
        behavior=behavior,
        extra_observed=[
            Capability.model_validate(entry)
            for entry in document.get("extra_observed") or []
        ],
        notes=document.get("notes") or [],
    )


def build_backend(args: argparse.Namespace, argv: Sequence[str]) -> SandboxBackend:
    if args.recording:
        return RecordingBackend(load_recording(args.recording))
    if args.docker:
        if not argv:
            raise SystemExit(
                "inspector: --docker için sunucu komutu gerekli (-- python /server/server.py)"
            )
        ensure_image(args.image)
        return DockerBackend(argv, image=args.image, mounts=args.mount)
    if args.stdio:
        if not argv:
            raise SystemExit("inspector: --stdio için sunucu komutu gerekli (-- python ...)")
        return StdioMCPBackend(argv)
    raise SystemExit("inspector: --recording, --stdio veya --docker gerekli")


def run_inspection(
    backend: SandboxBackend, *, artifact: str, digest: str
):
    # Keşif aşaması: backend tools listesini döndürür.
    discovery = backend.inspect([])
    tools = discovery.tools

    declared = declared_capabilities(tools)
    probes = build_probes(tools)

    # Gerçek koşum: probe'larla birlikte.
    result = backend.inspect(probes)

    return compute_diff(
        declared,
        result.observed,
        artifact=artifact,
        digest=digest,
        evidence=result.evidence,
        confidence=backend.confidence,
        sandbox=backend.sandbox,
    ), result


def _split_argv(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        index = list(argv).index("--")
        return list(argv[:index]), list(argv[index + 1 :])
    return list(argv), []


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    ours, rest = _split_argv(raw)

    parser = argparse.ArgumentParser(prog="agentgate-inspect")
    parser.add_argument("--recording", help="Kaydedilmiş davranış JSON'u")
    parser.add_argument("--stdio", action="store_true", help="Sunucuyu alt süreç olarak çalıştır")
    parser.add_argument(
        "--docker", action="store_true", help="Sunucuyu sertleştirilmiş konteynerde çalıştır"
    )
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="Docker sandbox imgesi")
    parser.add_argument(
        "--mount",
        action="append",
        default=[],
        metavar="KAYNAK:HEDEF",
        help="Konteynere salt-okunur bağlanacak yol, KAYNAK:HEDEF (tekrarlanabilir)",
    )
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--digest", default=None, help="Artefakt sha256 (verilmezse dosya özeti)")
    parser.add_argument("--digest-file", default=None, help="Özeti hesaplanacak dosya(lar), virgülle")
    parser.add_argument("--out", required=True, help="Manifest JSON çıktı yolu")
    parser.add_argument(
        "--suggest",
        default=None,
        metavar="YOL",
        help="Politika taslağı YAML çıktı yolu (manifestten üretilir)",
    )
    args = parser.parse_args(ours)

    backend = build_backend(args, rest)

    digest = args.digest
    if digest is None:
        if args.digest_file:
            digest = artifact_digest(p.strip() for p in args.digest_file.split(","))
        else:
            digest = "0" * 64
            print(
                "inspector: uyarı: --digest/--digest-file verilmedi; sıfır özet kullanılıyor",
                file=sys.stderr,
            )

    manifest, result = run_inspection(backend, artifact=args.artifact, digest=digest)

    suggest_path: Path | None = None
    if args.suggest:
        suggest_path = Path(args.suggest)
        try:
            suggested_yaml = render_policy_yaml(manifest)
        except PolicyError as exc:
            # Kanıt kaybı olmasın: inceleme çıktısı (manifest) yine yazılır.
            print(f"inspector: uyarı: politika taslağı üretilemedi: {exc}", file=sys.stderr)
            suggest_path = None
        else:
            suggest_path.parent.mkdir(parents=True, exist_ok=True)
            suggest_path.write_text(suggested_yaml, encoding="utf-8")
            manifest.suggested_policy = args.suggest

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(manifest.model_dump(mode="json"), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print(f"manifest: {out_path}")
    if suggest_path is not None:
        print(f"politika taslağı: {suggest_path}")
    print(f"araç sayısı: {len(manifest.declared) + len(manifest.undeclared)} gözlem, {len(manifest.findings)} bulgu")
    for finding in manifest.findings:
        print(f"  [{finding.severity.upper():8}] {finding.id}: {finding.title} ({finding.capability.target if finding.capability else '-'})")
    for note in result.notes:
        print(f"  not: {note}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
