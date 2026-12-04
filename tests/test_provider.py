import subprocess

import pytest

from tushka_pqc.provider import ProviderProbeError, probe_openssl


def test_probe_reports_provider_inventory_without_claiming_validation():
    calls = []

    def fake_runner(command, **kwargs):
        calls.append((command, kwargs))
        if command[1] == "version":
            key = "version"
        elif command[2] == "-providers":
            key = "providers"
        elif command[2] == "-kem-algorithms":
            key = "kem_algorithms"
        else:
            key = "signature_algorithms"
        output = {
            "version": "OpenSSL 3.5.10 1 Dec 2026",
            "providers": "Providers:\n  default",
            "kem_algorithms": "{ ML-KEM-768 } @ default",
            "signature_algorithms": "{ ML-DSA-65 } @ default",
        }[key]
        return subprocess.CompletedProcess(command, 0, output, "")

    report = probe_openssl(runner=fake_runner)

    assert report["status"] == "inventory_only"
    assert report["provider_requested"] == "default"
    assert "ML-KEM-768" in report["kem_algorithm_listing"]
    assert "ML-DSA-65" in report["signature_algorithm_listing"]
    assert any("not successful cryptographic operations" in item for item in report["limitations"])
    assert len(calls) == 4
    assert all(call[1]["timeout"] == 10 for call in calls)


def test_probe_rejects_unknown_provider():
    with pytest.raises(ValueError, match="provider must be"):
        probe_openssl(provider="experimental")


def test_probe_reports_missing_openssl():
    def missing_runner(command, **kwargs):
        raise FileNotFoundError(command[0])

    with pytest.raises(ProviderProbeError, match="not found"):
        probe_openssl(executable="missing-openssl", runner=missing_runner)


def test_probe_reports_version_command_failure():
    def failed_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "unsupported command")

    with pytest.raises(ProviderProbeError, match="unsupported command"):
        probe_openssl(runner=failed_runner)


def test_probe_records_optional_command_failures():
    def partial_runner(command, **kwargs):
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, "OpenSSL 3.4.0", "")
        if command[2] == "-providers":
            return subprocess.CompletedProcess(command, 0, "Providers: default", "")
        return subprocess.CompletedProcess(command, 1, "", "unsupported listing")

    report = probe_openssl(runner=partial_runner)

    assert "kem_algorithms" in report["command_errors"]
    assert "signature_algorithms" in report["command_errors"]
    assert report["status"] == "inventory_only"
