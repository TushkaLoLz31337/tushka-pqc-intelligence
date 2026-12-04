import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tushka_pqc.provider import ProviderProbeError
from tushka_pqc.signatures import mldsa_self_test


def _fake_runner_factory(*, accept_modified=False, unexpected_verify_error=False):
    def fake_runner(command, **kwargs):
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, "OpenSSL 3.5.10 1 Dec 2026", "")

        if command[1] == "genpkey":
            Path(command[command.index("-out") + 1]).write_bytes(b"private-key")
        elif command[1] == "pkey":
            Path(command[command.index("-out") + 1]).write_bytes(b"public-key")
        elif command[1] == "pkeyutl" and "-sign" in command:
            Path(command[command.index("-out") + 1]).write_bytes(b"signature")
        elif command[1] == "pkeyutl" and "-verify" in command:
            signature = Path(command[command.index("-sigfile") + 1]).read_bytes()
            if signature == b"signature" or accept_modified:
                return subprocess.CompletedProcess(
                    command, 0, "Signature Verified Successfully", ""
                )
            if unexpected_verify_error:
                return subprocess.CompletedProcess(command, 1, "", "permission denied")
            return subprocess.CompletedProcess(
                command,
                1,
                "Signature Verification Failure",
                "provider signature failure",
            )
        return subprocess.CompletedProcess(command, 0, "", "")

    return fake_runner


def test_mldsa_self_test_signs_verifies_and_rejects_modified_signature():
    report = mldsa_self_test(runner=_fake_runner_factory())

    assert report["status"] == "passed"
    assert report["algorithm"] == "ML-DSA-87"
    assert report["checks"]["valid_signature_verification"] == "passed"
    assert report["checks"]["modified_signature_rejection"] == "passed"
    assert "signature.bin" not in str(report)


def test_mldsa_self_test_rejects_unsupported_parameter_set():
    with pytest.raises(ValueError, match="parameter_set"):
        mldsa_self_test(parameter_set="ML-DSA-999", runner=_fake_runner_factory())


def test_mldsa_self_test_requires_openssl_35():
    def old_openssl(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "OpenSSL 3.0.13 30 Jan 2024", "")

    with pytest.raises(ProviderProbeError, match="requires OpenSSL 3.5.0"):
        mldsa_self_test(runner=old_openssl)


def test_mldsa_self_test_does_not_treat_unexpected_verify_errors_as_rejection():
    with pytest.raises(ProviderProbeError, match="unexpected reason"):
        mldsa_self_test(runner=_fake_runner_factory(unexpected_verify_error=True))


def test_mldsa_self_test_detects_modified_signature_acceptance():
    with pytest.raises(ProviderProbeError, match="accepted a modified signature"):
        mldsa_self_test(runner=_fake_runner_factory(accept_modified=True))


def test_mldsa_self_test_with_installed_openssl_when_supported():
    executable = shutil.which("openssl")
    if executable is None:
        pytest.skip("OpenSSL is not installed")

    version_result = subprocess.run(
        [executable, "version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version_result.stdout)
    if version_result.returncode != 0 or match is None:
        pytest.skip("OpenSSL version could not be determined")
    if tuple(int(part) for part in match.groups()) < (3, 5, 0):
        pytest.skip("OpenSSL 3.5.0 or newer is required for the integration test")

    report = mldsa_self_test(executable=executable)
    assert report["status"] == "passed"
    assert report["algorithm"] == "ML-DSA-87"
