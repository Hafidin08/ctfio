"""Tests for `ctfio extract`."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from click.testing import CliRunner

from ctfio.cli import main


def test_extract_embedded_zip_and_recursive_analysis(
    jpeg_with_embedded_zip: Path,
    tmp_path: Path,
) -> None:
    runner = CliRunner(env={"NO_COLOR": "1"})
    out_dir = tmp_path / "ctfio_output"
    report_path = tmp_path / "extract.json"

    result = runner.invoke(
        main,
        [
            "extract",
            str(jpeg_with_embedded_zip),
            "--output",
            str(out_dir),
            "--json",
            str(report_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "[+] Extracted:" in result.output
    assert "[FLAG]" in result.output
    assert "flag{embedded_zip_success}" in result.output

    extracted_file = out_dir / "evidence" / "notes.txt"
    assert extracted_file.exists()

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["extracted_count"] == 1
    rec = data["extracted_files"][0]
    assert rec["archive_type"] == "ZIP"
    assert "flag{embedded_zip_success}" in rec["scan"]["flags"]
    assert "flag{embedded_zip_success}" in rec["strings"]["flags"]


def test_extract_embedded_gzip(binary_with_embedded_gzip: Path, tmp_path: Path) -> None:
    runner = CliRunner()
    out_dir = tmp_path / "gz_out"
    report_path = tmp_path / "gz_extract.json"

    result = runner.invoke(
        main,
        [
            "extract",
            str(binary_with_embedded_gzip),
            "--output",
            str(out_dir),
            "--json",
            str(report_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "HTB{gzip_embedded_ok}" in result.output
    assert (out_dir / "backup.log").exists()

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["extracted_count"] == 1
    assert data["extracted_files"][0]["archive_type"] == "GZIP"


def test_extract_prevents_zip_slip(tmp_path: Path) -> None:
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w") as zf:
        zf.writestr("../../escaped.txt", "CTF{sanitized_path}\n")

    archive_path = tmp_path / "traversal.zip"
    archive_path.write_bytes(zip_buf.getvalue())
    out_dir = tmp_path / "safe_out"

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["extract", str(archive_path), "--output", str(out_dir)],
    )

    assert result.exit_code == 0, result.output
    assert (out_dir / "escaped.txt").exists()
    assert not (tmp_path.parent / "escaped.txt").exists()
    assert "CTF{sanitized_path}" in result.output
