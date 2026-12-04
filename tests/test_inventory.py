from pathlib import Path

from tushka_pqc.inventory import scan_path

def test_scan_finds_candidate_and_is_read_only(tmp_path: Path):
    source = tmp_path / "sample.py"
    original = 'algorithm = "RSA-2048"\\n'
    source.write_text(original, encoding="utf-8")
    result = scan_path(tmp_path)
    assert result["files_inspected"] == 1
    assert any(item["indicator"] == "RSA" for item in result["findings"])
    assert source.read_text(encoding="utf-8") == original
    assert result["findings"][0]["confidence"] == "low"

def test_scan_skips_binary_files(tmp_path: Path):
    (tmp_path / "binary.bin").write_bytes(b"\\x00\\x01\\x02")
    result = scan_path(tmp_path)
    assert result["files_inspected"] == 0
    assert result["files_skipped"] == 1
