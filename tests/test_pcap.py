"""Tests for `ctfio pcap`."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from ctfio.cli import main


def test_pcap_top_ips_and_high_port_flag_detection(
    realistic_pcap: Path,
    tmp_path: Path,
) -> None:
    runner = CliRunner(env={"NO_COLOR": "1"})
    report_path = tmp_path / "pcap.json"

    result = runner.invoke(
        main,
        ["pcap", str(realistic_pcap), "--json", str(report_path)],
    )

    assert result.exit_code == 0, result.output
    assert "[?] Top IP: 192.168.1.10" in result.output
    assert "[FLAG]" in result.output
    assert "flag{pcap_payload_found}" in result.output
    assert "4444" in result.output
    # Payloads on privileged ports <= 1024 must be excluded
    assert "flag{low_port_ignored}" not in result.output

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["command"] == "pcap"
    assert data["total_packets"] == 28
    assert len(data["top_ips"]) == 5
    assert data["top_ips"][0]["ip"] == "192.168.1.10"
    assert len(data["flag_findings"]) == 3
    assert all(f["dst_port"] == 4444 for f in data["flag_findings"])
    assert all(f["flag"] == "flag{pcap_payload_found}" for f in data["flag_findings"])
