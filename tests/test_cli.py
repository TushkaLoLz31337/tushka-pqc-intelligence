import json
from pathlib import Path

from tushka_pqc.cli import main


def test_cli_json_output(tmp_path: Path, capsys):
    source = tmp_path / "sample.py"
    source.write_text('key_type = "RSA"\n', encoding="utf-8")

    result = main(["scan", str(tmp_path), "--format", "json"])

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert result == 0
    assert report["scanner"] == "tushka-pqc-inventory"
    assert report["findings"][0]["indicator"] == "RSA"


def test_cli_writes_report_to_file(tmp_path: Path):
    source = tmp_path / "sample.py"
    source.write_text('key_type = "ML-KEM"\n', encoding="utf-8")
    output = tmp_path / "report.json"

    result = main(["scan", str(tmp_path), "--format", "json", "--output", str(output)])

    assert result == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["findings"][0]["indicator"] == "ML-KEM"


def test_cli_returns_error_for_missing_target(tmp_path: Path, capsys):
    result = main(["scan", str(tmp_path / "missing")])

    captured = capsys.readouterr()
    assert result == 2
    assert "path does not exist" in captured.err


def test_provider_probe_cli_json(monkeypatch, capsys):
    from tushka_pqc import cli

    monkeypatch.setattr(
        cli,
        "probe_openssl",
        lambda executable, provider: {
            "provider_requested": provider,
            "openssl_version": "OpenSSL 3.5.10",
            "status": "inventory_only",
            "provider_listing": "default",
            "kem_algorithm_listing": "ML-KEM-768",
            "signature_algorithm_listing": "ML-DSA-65",
            "command_errors": {},
        },
    )

    result = main(["provider", "probe", "--format", "json"])

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert result == 0
    assert report["status"] == "inventory_only"
    assert report["provider_requested"] == "default"
