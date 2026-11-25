"""Benchmark CLI: python -m benchmarks {latency,determinism,asr,inspect}.

Tam koşular elle/CI'da yapılır (varsayılan pytest paketi yalnızca küçük-N
duman testleri içerir — Stop kancası 15 sn bütçesi). `inspect --backend
docker` gerçek DockerBackend + strace kullanır (imajda Node/npx yok).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from benchmarks.asr import run_asr
from benchmarks.determinism import run_determinism
from benchmarks.inspect_corpus import run_inspection_corpus, select_servers
from benchmarks.latency import measure_latency
from benchmarks.report import render_json, render_markdown


def _emit(document: str, out: str | None) -> None:
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document, encoding="utf-8")
        print(f"rapor: {path}")
    else:
        print(document, end="")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentgate-benchmarks")
    sub = parser.add_subparsers(dest="command", required=True)

    latency_parser = sub.add_parser("latency", help="Çağrı başına ek yük (p50/p95/p99)")
    latency_parser.add_argument("--calls", type=int, default=1000)
    latency_parser.add_argument("--out", default=None, help="Markdown rapor yolu")
    latency_parser.add_argument("--json", action="store_true", help="Makine okunur çıktı")

    determinism_parser = sub.add_parser("determinism", help="Replay determinizmi")
    determinism_parser.add_argument("--events", type=int, default=1000)
    determinism_parser.add_argument("--out", default=None, help="Markdown rapor yolu")
    determinism_parser.add_argument("--json", action="store_true", help="Makine okunur çıktı")

    asr_parser = sub.add_parser("asr", help="Saldırı başarı oranı + yanlış ret")
    asr_parser.add_argument("--out", default=None, help="Markdown rapor yolu")
    asr_parser.add_argument("--json", action="store_true", help="Makine okunur çıktı")

    inspect_parser = sub.add_parser("inspect", help="İnceleme korpusu (recall/precision)")
    inspect_parser.add_argument(
        "--backend", choices=("stdio", "docker"), default="stdio",
        help="stdio: hızlı yanıt-hasadı; docker: gerçek sandbox + strace",
    )
    inspect_parser.add_argument(
        "--servers", default=None,
        help="Virgülle ayrılmış sunucu isimleri (varsayılan: tümü)",
    )
    inspect_parser.add_argument("--out", default=None, help="Markdown rapor yolu")
    inspect_parser.add_argument("--json", action="store_true", help="Makine okunur çıktı")

    args = parser.parse_args(sys.argv[1:] if argv is None else list(argv))

    if args.command == "latency":
        report = measure_latency(calls=args.calls)
        document = render_json(latency=report) if args.json else render_markdown(latency=report)
        _emit(document, args.out)
        return 0

    if args.command == "determinism":
        report = run_determinism(events=args.events)
        document = (
            render_json(determinism=report) if args.json else render_markdown(determinism=report)
        )
        _emit(document, args.out)
        return 0

    if args.command == "asr":
        report = run_asr()
        document = render_json(asr=report) if args.json else render_markdown(asr=report)
        _emit(document, args.out)
        return 0

    if args.command == "inspect":
        if args.servers:
            servers = select_servers(args.servers.split(","))
            report = run_inspection_corpus(servers=servers, backend=args.backend)
        else:
            report = run_inspection_corpus(backend=args.backend)
        document = (
            render_json(inspect=report) if args.json else render_markdown(inspect=report)
        )
        _emit(document, args.out)
        return 0

    # argparse required=True bunu engeller; savunma amacıyla tip-güvenli.
    parser.error(f"bilinmeyen komut: {args.command}")
    raise AssertionError  # parser.error SystemExit fırlatır, buraya gelinmez


if __name__ == "__main__":
    raise SystemExit(main())
