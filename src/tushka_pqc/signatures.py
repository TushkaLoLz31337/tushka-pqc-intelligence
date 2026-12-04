from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from tushka_pqc.provider import ProviderProbeError

SUPPORTED_SIGNATURE_SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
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


def _verify_signature(
    command: list[str],
    *,
    runner: Any,
) -> bool:
    try:
        result = runner(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except FileNotFoundError as exc:
        raise ProviderProbeError(f"OpenSSL executable not found: {command[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ProviderProbeError("OpenSSL signature verification timed out") from exc

    if result.returncode == 0:
        return True

    detail = f"{result.stdout or ''}\n{result.stderr or ''}"
    if "Signature Verification Failure" in detail or "provider signature failure" in detail:
        return False
    raise ProviderProbeError(
        "OpenSSL signature verification failed for an unexpected reason: "
        + (detail.strip() or "no diagnostic output")
    )


def _read_file(path: Path, label: str) -> bytes:
    try:
        value = path.read_bytes()
    except OSError as exc:
        raise ProviderProbeError(f"OpenSSL did not produce the {label} output") from exc
    if not value:
        raise ProviderProbeError(f"OpenSSL produced an empty {label} output")
    return value


def mldsa_self_test(
    executable: str = "openssl",
    parameter_set: str = "ML-DSA-87",
    *,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    """Run an ephemeral ML-DSA sign/verify and modified-signature check."""
    if parameter_set not in SUPPORTED_SIGNATURE_SETS:
        raise ValueError(
            "parameter_set must be one of " + ", ".join(SUPPORTED_SIGNATURE_SETS)
        )

    version_result = _run([executable, "version"], runner=runner, timeout=10)
    version = (version_result.stdout or "").strip()
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        raise ProviderProbeError(f"Could not parse OpenSSL version: {version}")
    version_tuple = tuple(int(part) for part in match.groups())
    if version_tuple < OPENSSL_MINIMUM:
        raise ProviderProbeError(
            f"ML-DSA self-test requires OpenSSL 3.5.0 or newer; detected: {version}"
        )

    with tempfile.TemporaryDirectory(prefix="tushka-pqc-mldsa-") as temp_dir:
        work = Path(temp_dir)
        private_key = work / "ephemeral-private.pem"
        public_key = work / "ephemeral-public.pem"
        message = work / "message.bin"
        signature = work / "signature.bin"
        modified_signature = work / "modified-signature.bin"
        message.write_bytes(b"Tushka PQC ML-DSA operational self-test v1\n")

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
                "-sign",
                "-in",
                str(message),
                "-inkey",
                str(private_key),
                "-out",
                str(signature),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        valid_signature = _verify_signature(
            [
                executable,
                "pkeyutl",
                "-verify",
                "-in",
                str(message),
                "-inkey",
                str(public_key),
                "-pubin",
                "-sigfile",
                str(signature),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        if not valid_signature:
            raise ProviderProbeError("ML-DSA rejected a signature it had just generated")

        signature_bytes = _read_file(signature, "signature")
        modified = bytes([signature_bytes[0] ^ 0x01]) + signature_bytes[1:]
        modified_signature.write_bytes(modified)
        modified_valid = _verify_signature(
            [
                executable,
                "pkeyutl",
                "-verify",
                "-in",
                str(message),
                "-inkey",
                str(public_key),
                "-pubin",
                "-sigfile",
                str(modified_signature),
                "-provider",
                "default",
            ],
            runner=runner,
        )
        if modified_valid:
            raise ProviderProbeError("ML-DSA accepted a modified signature")

    return {
        "schema_version": "1.0",
        "operation": "mldsa_self_test",
        "status": "passed",
        "algorithm": parameter_set,
        "provider": "OpenSSL default provider",
        "openssl_version": version,
        "checks": {
            "ephemeral_key_generation": "passed",
            "signature_generation": "passed",
            "valid_signature_verification": "passed",
            "modified_signature_rejection": "passed",
            "temporary_private_key_cleanup": "completed",
        },
        "security_boundary": [
            "This is a local operational smoke test, not a complete FIPS 204 validation.",
            "This does not establish FIPS 140 validation or approved-mode operation.",
            "Ephemeral private keys and signatures are not returned or retained.",
            "A successful test does not qualify this application for production security use.",
        ],
    }
