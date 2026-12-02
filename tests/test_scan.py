"""Tests for `ctfio scan`."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from ctfio.cli import main


def test_scan_jpeg_high_entropy_and_json(jpeg_with_embedded_zip: Path, tmp_path: Path) -> None:
    runner = CliRunner(env={"NO_COLOR": "1"})
    report_path = tmp_path / "scan.json"

    result = runner.invoke(
        main,
        ["--json", str(report_path), "scan", str(jpeg_with_embedded_zip)],
    )

    assert result.exit_code == 0, result.output
    assert "[+] Scanning:" in result.output
    assert "JPEG image data" in result.output
    assert "[+] SHA256" in result.output
    assert "[!] Entropy" in result.output
    assert "High - possibly compressed or encrypted" in result.output

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["command"] == "scan"
    assert "JPEG" in data["type"]
    assert data["entropy_level"] == "high"
    assert len(data["sha256"]) == 64


def test_scan_emits_ansi_colors_by_default(service_log_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", str(service_log_file)])

    assert result.exit_code == 0, result.output
    assert "\x1b[1;32m[+]\x1b[0m" in result.output
    assert "\x1b[36m[?]\x1b[0m" in result.output
    assert "\x1b[1;31m[FLAG]" in result.output


def test_scan_detects_plaintext_flag(service_log_file: Path, tmp_path: Path) -> None:
    runner = CliRunner()
    report_path = tmp_path / "log_scan.json"

    result = runner.invoke(
        main,
        ["scan", str(service_log_file), "--json", str(report_path)],
    )

    assert result.exit_code == 0, result.output
    assert "[FLAG]" in result.output
    assert "flag{plain_text_flag}" in result.output

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert "flag{plain_text_flag}" in data["flags"]
