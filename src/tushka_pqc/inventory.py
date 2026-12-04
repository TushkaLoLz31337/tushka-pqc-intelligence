from __future__ import annotations

import hashlib
import re
from pathlib import Path

PATTERNS = (
    (
        "public-key",
        "RSA",
        r"\bRSA(?:\s*[-_]?\s*(?:2048|3072|4096))?\b|"
        r"rsa_(?:generate|encrypt|decrypt|sign|verify)",
    ),
    (
        "public-key",
        "Elliptic-curve cryptography",
        r"\b(?:ECDSA|ECDH|Ed25519|X25519|secp256r1|prime256v1)\b",
    ),
    ("key-exchange", "Diffie-Hellman", r"\b(?:DH|DHE|ECDHE)\b"),
    ("symmetric", "AES", r"\bAES(?:[-_ ]?(?:128|192|256))?\b"),
    ("hash", "SHA-1", r"\bSHA[-_]?1\b"),
    ("hash", "SHA-2", r"\bSHA[-_]?(?:224|256|384|512)\b"),
    ("pqc", "ML-KEM", r"\bML[-_]?KEM\b"),
    ("pqc", "ML-DSA", r"\bML[-_]?DSA\b"),
    ("pqc", "SLH-DSA", r"\bSLH[-_]?DSA\b"),
)
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".tox",
    "dist",
    "build",
}
TEXT_SUFFIXES = {
    ".py",
    ".toml",
    ".cfg",
    ".ini",
    ".yaml",
    ".yml",
    ".json",
    ".xml",
    ".properties",
    ".conf",
    ".cnf",
    ".md",
    ".txt",
    ".java",
    ".go",
    ".rs",
    ".js",
    ".ts",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".sh",
    ".ps1",
    ".gradle",
}


def _iter_files(target: Path):
    if target.is_file():
        yield target
        return
    for path in target.rglob("*"):
        if not any(part in SKIP_DIRS for part in path.parts) and path.is_file():
            yield path


def scan_path(target: Path, *, max_file_bytes: int = 1_000_000) -> dict:
    target = target.expanduser().resolve()
    if not target.exists():
        raise ValueError(f"path does not exist: {target}")
    if not target.is_dir() and not target.is_file():
        raise ValueError(f"path is not a regular file or directory: {target}")
    if max_file_bytes < 1:
        raise ValueError("max_file_bytes must be positive")

    findings = []
    inspected = 0
    skipped = 0

    for path in _iter_files(target):
        if path.suffix.lower() not in TEXT_SUFFIXES:
            skipped += 1
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                skipped += 1
                continue
            raw = path.read_bytes()
            content = raw.decode("utf-8", errors="ignore")
        except OSError:
            skipped += 1
            continue

        inspected += 1
        relative_path = str(path.relative_to(target)) if target.is_dir() else path.name
        file_digest = hashlib.sha256(raw).hexdigest()

        for line_no, line in enumerate(content.splitlines(), 1):
            for category, indicator, pattern in PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(
                        {
                            "category": category,
                            "indicator": indicator,
                            "path": relative_path,
                            "line": line_no,
                            "confidence": "low",
                            "evidence": "text-pattern-match",
                            "file_sha256": file_digest,
                        }
                    )

    return {
        "schema_version": "1.0.0",
        "scanner": "tushka-pqc-inventory",
        "scanner_version": "0.1.0.dev0",
        "target": str(target),
        "files_inspected": inspected,
        "files_skipped": skipped,
        "findings": findings,
        "limitations": [
            "Heuristic text scan only; not a complete cryptographic inventory.",
            "A match does not prove active use or exploitability.",
            (
                "Dynamic configuration, binaries, native dependencies, hardware, "
                "and remote services may not be detected."
            ),
            "No files are modified and no network connections are made.",
        ],
    }
