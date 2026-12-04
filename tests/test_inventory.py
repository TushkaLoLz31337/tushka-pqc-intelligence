from pathlib import Path

import pytest

from tushka_pqc.inventory import scan_path


def test_scan_finds_candidate_and_is_read_only(tmp_path: Path):
    source = tmp_path / "sample.py"
    original = 'algorithm = "RSA-2048"\n'
    source.write_text(original, encoding="utf-8")

    result = scan_path(tmp_path)

    assert result["files_inspected"] == 1
    assert any(item["indicator"] == "RSA" for item in result["findings"])
    assert source.read_text(encoding="utf-8") == original
    assert result["findings"][0]["confidence"] == "low"
    assert len(result["findings"][0]["file_sha256"]) == 64


def test_scan_skips_binary_files(tmp_path: Path):
    (tmp_path / "binary.bin").write_bytes(b"\x00\x01\x02")

    result = scan_path(tmp_path)

    assert result["files_inspected"] == 0
    assert result["files_skipped"] == 1


def test_scan_reports_pqc_indicators(tmp_path: Path):
    source = tmp_path / "crypto.py"
    source.write_text("kem = ML-KEM-768\nsignature = ML-DSA-65\n", encoding="utf-8")

    result = scan_path(tmp_path)

    indicators = {item["indicator"] for item in result["findings"]}
    assert {"ML-KEM", "ML-DSA"} <= indicators


def test_scan_respects_max_file_size(tmp_path: Path):
    (tmp_path / "large.py").write_text("# " + ("x" * 100), encoding="utf-8")

    result = scan_path(tmp_path, max_file_bytes=10)

    assert result["files_inspected"] == 0
    assert result["files_skipped"] == 1


def test_scan_rejects_missing_path(tmp_path: Path):
    with pytest.raises(ValueError, match="path does not exist"):
        scan_path(tmp_path / "missing")


def test_scan_rejects_non_positive_size_limit(tmp_path: Path):
    with pytest.raises(ValueError, match="must be positive"):
        scan_path(tmp_path, max_file_bytes=0)
