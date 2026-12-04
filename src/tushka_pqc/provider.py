from __future__ import annotations

import subprocess
from collections.abc import Callable
from typing import Any


class ProviderProbeError(RuntimeError):
    """Raised when the local OpenSSL executable cannot be inspected."""


Runner = Callable[..., subprocess.CompletedProcess[str]]


def probe_openssl(
    executable: str = "openssl",
    provider: str = "default",
    *,
    runner: Runner = subprocess.run,
) -> dict[str, Any]:
    """Inspect locally advertised OpenSSL provider capabilities without performing crypto.

    This is an inventory probe only. Listing an algorithm does not establish that a
    cryptographic operation is correct, approved, interoperable, or safe to deploy.
    """
    if provider not in {"default", "fips"}:
        raise ValueError("provider must be 'default' or 'fips'")

    commands = {
        "version": [executable, "version", "-a"],
        "providers": [
            executable,
            "list",
            "-providers",
            "-verbose",
            "-provider",
            provider,
        ],
        "kem_algorithms": [
            executable,
            "list",
            "-kem-algorithms",
            "-provider",
            provider,
        ],
        "signature_algorithms": [
            executable,
            "list",
            "-signature-algorithms",
            "-provider",
            provider,
        ],
    }
    results: dict[str, str] = {}
    errors: dict[str, str] = {}

    for name, command in commands.items():
        try:
            completed = runner(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except FileNotFoundError as exc:
            raise ProviderProbeError(
                f"OpenSSL executable not found: {executable}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            errors[name] = "command timed out after 10 seconds"
            continue

        output = (completed.stdout or "").strip()
        if completed.returncode != 0:
            detail = (completed.stderr or output or "command failed").strip()
            errors[name] = detail
        else:
            results[name] = output

    if "version" not in results:
        detail = errors.get("version", "OpenSSL version could not be read")
        raise ProviderProbeError(detail)

    return {
        "schema_version": "1.0",
        "probe": "openssl-provider-inventory",
        "status": "inventory_only",
        "provider_requested": provider,
        "openssl_version": results["version"],
        "provider_listing": results.get("providers"),
        "kem_algorithm_listing": results.get("kem_algorithms"),
        "signature_algorithm_listing": results.get("signature_algorithms"),
        "command_errors": errors,
        "limitations": [
            "Listings show advertised algorithms, not successful cryptographic operations.",
            "No key material is generated, imported, exported, or persisted.",
            "No FIPS approval is inferred from provider presence or algorithm names.",
            "No interoperability, side-channel, or security validation is performed.",
        ],
    }
