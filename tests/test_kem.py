import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tushka_pqc.kem import mlkem_self_test
from tushka_pqc.provider import ProviderProbeError


def _fake_runner_factory(*, mismatch=False, accept_modified_as_original=False):
    def fake_runner(command, **kwargs):
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, "OpenSSL 3.5.10 1 Dec 2026", "")

        if command[1] == "genpkey":
            Path(command[command.index("-out") + 1]).write_bytes(b"private-key")
        elif command[1] == "pkey":
            Path(command[command.index("-out") + 1]).write_bytes(b"public-key")
        elif command[1] == "pkeyutl" and "-encap" in command:
            Path(command[command.index("-out") + 1]).write_bytes(b"ciphertext")
            Path(command[command.index("-secret") + 1]).write_bytes(b"shared-secret")
        elif command[1] == "pkeyutl" and "-decap" in command:
            input_bytes = Path(command[command.index("-in") + 1]).read_bytes()
            output = Path(command[command.index("-secret") + 1])
            if input_bytes == b"ciphertext":
                output.write_bytes(b"different-secret" if mismatch else b"shared-secret")
            else:
                output.write_bytes(
                    b"shared-secret" if accept_modified_as_original else b"different-secret"
                )
        return subprocess.CompletedProcess(command, 0, "", "")

    return fake_runner


def test_mlkem_self_test_runs_round_trip_and_modified_ciphertext_check():
    report = mlkem_self_test(runner=_fake_runner_factory())

    assert report["status"] == "passed"
    assert report["algorithm"] == "ML-KEM-1024"
    assert report["checks"]["decapsulation_shared_secret_match"] == "passed"
    assert report["checks"]["modified_ciphertext_implicit_rejection"] == "passed"
    assert "shared-secret" not in str(report)


def test_mlkem_self_test_rejects_unsupported_parameter_set():
    with pytest.raises(ValueError, match="parameter_set"):
        mlkem_self_test(parameter_set="ML-KEM-999", runner=_fake_runner_factory())


def test_mlkem_self_test_requires_openssl_35():
    def old_openssl(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "OpenSSL 3.0.13 30 Jan 2024", "")

    with pytest.raises(ProviderProbeError, match="requires OpenSSL 3.5.0"):
        mlkem_self_test(runner=old_openssl)


def test_mlkem_self_test_fails_when_shared_secrets_do_not_match():
    with pytest.raises(ProviderProbeError, match="do not match"):
        mlkem_self_test(runner=_fake_runner_factory(mismatch=True))


def test_mlkem_self_test_detects_modified_ciphertext_rejection_failure():
    with pytest.raises(ProviderProbeError, match="implicit-rejection check failed"):
        mlkem_self_test(
            runner=_fake_runner_factory(accept_modified_as_original=True)
        )


def test_mlkem_self_test_with_installed_openssl_when_supported():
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

    report = mlkem_self_test(executable=executable)
    assert report["status"] == "passed"
    assert report["algorithm"] == "ML-KEM-1024"
