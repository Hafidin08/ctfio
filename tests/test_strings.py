"""Tests for `ctfio strings`."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from ctfio.cli import main


def test_strings_decode_base64_hex_and_flags(service_log_file: Path, tmp_path: Path) -> None:
    runner = CliRunner()
    report_path = tmp_path / "strings.json"

    result = runner.invoke(
        main,
        [
            "strings",
            str(service_log_file),
            "--min-len",
            "4",
            "--decode",
            "--json",
            str(report_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "[B64] flag{test_decode}" in result.output
    assert "[HEX] hello_ctfio" in result.output
    assert "[FLAG]" in result.output
    assert "flag{plain_text_flag}" in result.output

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["command"] == "strings"
    assert "flag{test_decode}" in data["flags"]
    assert "flag{plain_text_flag}" in data["flags"]
    encodings = {entry["encoding"]: entry["decoded"] for entry in data["decoded"]}
    assert encodings["B64"] == "flag{test_decode}"
    assert encodings["HEX"] == "hello_ctfio"


def test_strings_without_decode_skips_decoding(service_log_file: Path) -> None:
    runner = CliRunner()

    result = runner.invoke(main, ["strings", str(service_log_file), "--min-len", "6"])

    assert result.exit_code == 0, result.output
    assert "[B64]" not in result.output
    assert "[HEX]" not in result.output
    assert "flag{plain_text_flag}" in result.output
