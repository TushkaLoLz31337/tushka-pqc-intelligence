from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tushka_pqc import __version__
from tushka_pqc.inventory import scan_path

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tushka-pqc", description="Local-first PQC inventory toolkit.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Read-only heuristic scan for cryptographic dependencies.")
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=("json", "text"), default="text")
    scan.add_argument("--output", type=Path)
    scan.add_argument("--max-file-bytes", type=int, default=1_000_000)
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        try:
            report = scan_path(args.path, max_file_bytes=args.max_file_bytes)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            rendered = json.dumps(report, indent=2)
        else:
            rendered = "\\n".join([
                "Tushka PQC — cryptographic inventory (heuristic)",
                f"Target: {report['target']}",
                f"Files inspected: {report['files_inspected']}",
                f"Files skipped: {report['files_skipped']}",
                f"Candidate findings: {len(report['findings'])}",
                "NOTICE: candidates are not proof of active use or exploitability.",
                *[f"- [{f['confidence']}] {f['category']}: {f['indicator']} ({f['path']}:{f['line']})" for f in report["findings"]]
            ])
        if args.output:
            args.output.write_text(rendered + "\\n", encoding="utf-8")
        else:
            print(rendered)
        return 0
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
