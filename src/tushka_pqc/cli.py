from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tushka_pqc import __version__
from tushka_pqc.inventory import scan_path
from tushka_pqc.kem import mlkem_self_test
from tushka_pqc.provider import ProviderProbeError, probe_openssl
from tushka_pqc.signatures import mldsa_self_test


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tushka-pqc",
        description="Local-first PQC inventory toolkit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser(
        "scan",
        help="Read-only heuristic scan for cryptographic dependencies.",
    )
    scan.add_argument("path", type=Path)
    scan.add_argument("--format", choices=("json", "text"), default="text")
    scan.add_argument("--output", type=Path)
    scan.add_argument("--max-file-bytes", type=int, default=1_000_000)

    provider = subparsers.add_parser(
        "provider",
        help="Inspect and test locally available cryptographic provider capabilities.",
    )
    provider_subparsers = provider.add_subparsers(dest="provider_command", required=True)
    probe = provider_subparsers.add_parser(
        "probe",
        help="Inventory OpenSSL provider listings; does not perform cryptographic operations.",
    )
    probe.add_argument("--openssl", default="openssl", help="OpenSSL executable path.")
    probe.add_argument("--provider", choices=("default", "fips"), default="default")
    probe.add_argument("--format", choices=("json", "text"), default="text")
    probe.add_argument("--output", type=Path)

    mlkem = provider_subparsers.add_parser(
        "mlkem-self-test",
        help="Run an ephemeral ML-KEM round trip and modified-ciphertext check.",
    )
    mlkem.add_argument("--openssl", default="openssl", help="OpenSSL executable path.")
    mlkem.add_argument(
        "--parameter-set",
        choices=("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"),
        default="ML-KEM-1024",
    )
    mlkem.add_argument("--format", choices=("json", "text"), default="text")
    mlkem.add_argument("--output", type=Path)

    mldsa = provider_subparsers.add_parser(
        "mldsa-self-test",
        help="Run an ephemeral ML-DSA sign/verify and modified-signature check.",
    )
    mldsa.add_argument("--openssl", default="openssl", help="OpenSSL executable path.")
    mldsa.add_argument(
        "--parameter-set",
        choices=("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
        default="ML-DSA-87",
    )
    mldsa.add_argument("--format", choices=("json", "text"), default="text")
    mldsa.add_argument("--output", type=Path)
    return parser


def _write_output(rendered: str, output: Path | None) -> None:
    if output:
        output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "provider":
        if args.provider_command == "mldsa-self-test":
            try:
                report = mldsa_self_test(args.openssl, args.parameter_set)
            except (OSError, ValueError, ProviderProbeError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            if args.format == "json":
                rendered = json.dumps(report, indent=2)
            else:
                lines = [
                    "Tushka PQC — ML-DSA operational self-test",
                    f"Algorithm: {report['algorithm']}",
                    f"OpenSSL: {report['openssl_version']}",
                    f"Status: {report['status']}",
                    "Checks:",
                ]
                lines.extend(f"- {name}: {status}" for name, status in report["checks"].items())
                lines.append(
                    "NOTICE: operational smoke test only; not FIPS validation or "
                    "production qualification."
                )
                rendered = "\\n".join(lines)

            _write_output(rendered, args.output)
            return 0

        if args.provider_command == "mlkem-self-test":
            try:
                report = mlkem_self_test(args.openssl, args.parameter_set)
            except (OSError, ValueError, ProviderProbeError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            if args.format == "json":
                rendered = json.dumps(report, indent=2)
            else:
                lines = [
                    "Tushka PQC — ML-KEM operational self-test",
                    f"Algorithm: {report['algorithm']}",
                    f"OpenSSL: {report['openssl_version']}",
                    f"Status: {report['status']}",
                    "Checks:",
                ]
                lines.extend(f"- {name}: {status}" for name, status in report["checks"].items())
                lines.append(
                    "NOTICE: operational smoke test only; not FIPS validation or "
                    "production qualification."
                )
                rendered = "\n".join(lines)

            _write_output(rendered, args.output)
            return 0

        try:
            report = probe_openssl(args.openssl, args.provider)
        except (OSError, ValueError, ProviderProbeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            rendered = json.dumps(report, indent=2)
        else:
            lines = [
                "Tushka PQC — OpenSSL provider inventory",
                f"Provider requested: {report['provider_requested']}",
                f"OpenSSL: {report['openssl_version']}",
                "NOTICE: this is an inventory probe, not a cryptographic self-test or validation.",
            ]
            for key, label in (
                ("provider_listing", "Providers"),
                ("kem_algorithm_listing", "KEM algorithms"),
                ("signature_algorithm_listing", "Signature algorithms"),
            ):
                value = report[key]
                lines.append(f"{label}:\n{value}" if value else f"{label}: unavailable")
            if report["command_errors"]:
                error_text = json.dumps(report["command_errors"], sort_keys=True)
                lines.append(f"Command errors: {error_text}")
            rendered = "\n".join(lines)

        _write_output(rendered, args.output)
        return 0

    if args.command != "scan":
        return 2

    try:
        report = scan_path(args.path, max_file_bytes=args.max_file_bytes)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(report, indent=2)
    else:
        lines = [
            "Tushka PQC — cryptographic inventory (heuristic)",
            f"Target: {report['target']}",
            f"Files inspected: {report['files_inspected']}",
            f"Files skipped: {report['files_skipped']}",
            f"Candidate findings: {len(report['findings'])}",
            "NOTICE: candidates are not proof of active use or exploitability.",
        ]
        for finding in report["findings"]:
            lines.append(
                f"- [{finding['confidence']}] {finding['category']}: "
                f"{finding['indicator']} ({finding['path']}:{finding['line']})"
            )
        rendered = "\n".join(lines)

    _write_output(rendered, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
