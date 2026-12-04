from __future__ import annotations

import hmac
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from tushka_pqc.provider import ProviderProbeError

SUPPORTED_PARAMETER_SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
OPENSSL_MINIMUM = (3, 5, 0)


def _run(
    command: list[str],
    *,
    runner: Any,
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    try:
        result = runner(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise ProviderProbeError(f"OpenSSL executable not found: {command[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ProviderProbeError(f"OpenSSL command timed out: {' '.join(command[1:3])}") from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "command failed").strip()
        raise ProviderProbeError(f"OpenSSL command failed ({' '.join(command[1:3])}): {detail}")
    return result


def _read_secret(path: Path, label: str) -> bytes:
    try:
        value = path.read_bytes()
    except OSError as exc:
        raise ProviderProbeError(f"OpenSSL did not produce the {label} output") from exc
    if not value:
        raise ProviderProbeError(f"OpenSSL produced an empty {label} output")
    return value


def mlkem_self_test(
    executable: str = "openssl",
    parameter_set: str = "ML-KEM-1024",
    *,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    """Run a local ML-KEM round trip and implicit-rejection check using OpenSSL.

    Ephemeral private-key and shared-secret files are created in a private temporary
    directory and removed when the operation exits. No secret material is returned.
    This is an operational smoke test, not a FIPS validation or full conformance test.
    """
    if parameter_set not in SUPPORTED_PARAMETER_SETS:
        raise ValueError(
            "parameter_set must be one of " + ", ".join(SUPPORTED_PARAMETER_SETS)
        )

    version_result = _run([executable, "version"], runner=runner, timeout=10)
    version = (version_result.stdout or "").strip()
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        raise ProviderProbeError(f"Could not parse OpenSSL version: {version}")
    version_tuple = tuple(int(part) for part in match.groups())
    if version_tuple < OPENSSL_MINIMUM:
        raise ProviderProbeError(
            f"ML-KEM self-test requires OpenSSL 3.5.0 or newer; detected: {version}"
        )

    with tempfile.TemporaryDirectory(prefix="tushka-pqc-mlkem-") as temp_dir:
        work = Path(temp_dir)
        private_key = work / "ephemeral-private.pem"
        public_key = work / "ephemeral-public.pem"
        ciphertext = work / "encapsulation.bin"
        shared_encapsulated = work / "shared-encapsulated.bin"
        shared_decapsulated = work / "shared-decapsulated.bin"
        modified_ciphertext = work / "modified-encapsulation.bin"
        shared_modified = work / "shared-modified.bin"

        _run(
            [
                executable,
                "genpkey",
                "-algorithm",
                parameter_set,
                "-out",
                str(private_key),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        _run(
            [
                executable,
                "pkey",
                "-in",
                str(private_key),
                "-pubout",
                "-out",
                str(public_key),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        _run(
            [
                executable,
                "pkeyutl",
                "-encap",
                "-inkey",
                str(public_key),
                "-pubin",
                "-out",
                str(ciphertext),
                "-secret",
                str(shared_encapsulated),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        _run(
            [
                executable,
                "pkeyutl",
                "-decap",
                "-inkey",
                str(private_key),
                "-in",
                str(ciphertext),
                "-secret",
                str(shared_decapsulated),
                "-provider",
                "default",
            ],
            runner=runner,
        )

        encapsulated_secret = _read_secret(shared_encapsulated, "encapsulation secret")
        decapsulated_secret = _read_secret(shared_decapsulated, "decapsulation secret")
        if not hmac.compare_digest(encapsulated_secret, decapsulated_secret):
            raise ProviderProbeError("ML-KEM encapsulation/decapsulation secrets do not match")

        ciphertext_bytes = _read_secret(ciphertext, "ciphertext")
        modified = bytes([ciphertext_bytes[0] ^ 0x01]) + ciphertext_bytes[1:]
        modified_ciphertext.write_bytes(modified)
        _run(
            [
                executable,
                "pkeyutl",
                "-decap",
                "-inkey",
                str(private_key),
                "-in",
                str(modified_ciphertext),
                "-secret",
                str(shared_modified),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        modified_secret = _read_secret(shared_modified, "modified-ciphertext decapsulation")
        if hmac.compare_digest(encapsulated_secret, modified_secret):
            raise ProviderProbeError(
                "Modified ciphertext produced the original shared secret; "
                "implicit-rejection check failed"
            )

    return {
        "schema_version": "1.0",
        "operation": "mlkem_self_test",
        "status": "passed",
        "algorithm": parameter_set,
        "provider": "OpenSSL default provider",
        "openssl_version": version,
        "checks": {
            "ephemeral_key_generation": "passed",
            "encapsulation": "passed",
            "decapsulation_shared_secret_match": "passed",
            "modified_ciphertext_implicit_rejection": "passed",
            "temporary_secret_cleanup": "completed",
        },
        "security_boundary": [
            "This is a local operational smoke test, not a complete FIPS 203 validation.",
            "This does not establish FIPS 140 validation or approved-mode operation.",
            "Ephemeral test keys and shared secrets are not returned or retained.",
            "A successful test does not qualify this application for production security use.",
        ],
    }
