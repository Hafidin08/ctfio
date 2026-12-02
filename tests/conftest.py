"""Pytest fixtures generating realistic forensic artifacts in temporary directories."""

from __future__ import annotations

import gzip
import io
import logging
import random
import struct
import warnings
import zipfile
from pathlib import Path

import pytest

# Minimal valid baseline JFIF JPEG header + scan data
_JPEG_SOI_APP0 = bytes.fromhex(
    "ffd8ffe000104a46494600010101004800480000"
)
_JPEG_BODY_EOI = bytes.fromhex(
    "ffdb004300030202030202030303030403030405"
    "0805050404050a070706080c0a0c0c0b0a0b0b0d"
    "0e12100d0e110e0b0b1016101113141515150c0f"
    "171816141812141514"
    "ffc0000b080001000101011100"
    "ffc40014000100000000000000000000000000000009"
    "ffc40014100100000000000000000000000000000000"
    "ffda0008010100003f00d2cf20ffd9"
)


def _build_realistic_jpeg(payload_size: int = 4096) -> bytes:
    """Build a valid high-entropy JFIF JPEG with a deterministic APP2 metadata segment."""
    rng = random.Random(1337)
    icc_blob = b"ICC_PROFILE\x00\x01\x01" + rng.randbytes(payload_size)
    app2_segment = b"\xff\xe2" + struct.pack(">H", len(icc_blob) + 2) + icc_blob
    return _JPEG_SOI_APP0 + app2_segment + _JPEG_BODY_EOI


@pytest.fixture
def jpeg_with_embedded_zip(tmp_path: Path) -> Path:
    """Valid high-entropy JPEG with an appended ZIP containing evidence/notes.txt."""
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("evidence/notes.txt", "operator_note: flag{embedded_zip_success}\n")

    path = tmp_path / "capture_evidence.jpg"
    path.write_bytes(_build_realistic_jpeg() + zip_buf.getvalue())
    return path


@pytest.fixture
def binary_with_embedded_gzip(tmp_path: Path) -> Path:
    """Binary blob containing an embedded GZIP stream with an original filename header."""
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="backup.log", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(b"2026-11-18 backup completed: HTB{gzip_embedded_ok}\n")

    path = tmp_path / "firmware_dump.bin"
    path.write_bytes(b"\x00\x01FWIMG_V2\x00\x00" + gz_buf.getvalue() + b"\xff\xffEND")
    return path


@pytest.fixture
def service_log_file(tmp_path: Path) -> Path:
    """Realistic application log containing Base64, Hex, and plaintext flag artifacts."""
    content = (
        "2026-11-18 09:14:02 INFO  auth-service: session initialized user=analyst\n"
        "2026-11-18 09:14:05 DEBUG auth-service: token=ZmxhZ3t0ZXN0X2RlY29kZX0=\n"
        "2026-11-18 09:14:09 DEBUG config-loader: checksum_note=68656c6c6f5f637466696f\n"
        "2026-11-18 09:14:12 WARN  audit-trail: leaked_artifact=flag{plain_text_flag}\n"
    )
    path = tmp_path / "service_debug.log"
    path.write_text(content, encoding="utf-8")
    return path


@pytest.fixture
def realistic_pcap(tmp_path: Path) -> Path:
    """Multi-host PCAP with background traffic across >5 IPs and suspicious port 4444 traffic."""
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy.loading").setLevel(logging.ERROR)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw
        from scapy.utils import wrpcap

    eth = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
    packets = []

    # Background DNS traffic (8 packets)
    for i in range(8):
        packets.append(
            eth
            / IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=53000 + i, dport=53)
            / Raw(load=b"dns-query-example")
        )

    # Background HTTP traffic on privileged ports <= 1024 (6 packets, including a low-port decoy)
    for i in range(6):
        payload = b"flag{low_port_ignored}" if i == 0 else b"GET /index.html HTTP/1.1\r\n"
        packets.append(
            eth
            / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=80, dport=80, flags="PA", seq=10 + i)
            / Raw(load=payload)
        )

    # Additional hosts to ensure >5 distinct IPs for top-5 talker ranking
    for i in range(5):
        packets.append(
            eth
            / IP(src="192.168.1.42", dst="10.10.0.5")
            / TCP(sport=42000 + i, dport=22, flags="PA")
            / Raw(load=b"SSH-2.0-OpenSSH_9.6")
        )
    for i in range(4):
        packets.append(
            eth
            / IP(src="192.168.1.25", dst="1.1.1.1")
            / UDP(sport=51000 + i, dport=53)
            / Raw(load=b"dns-lookup")
        )
    for i in range(2):
        packets.append(
            eth
            / IP(src="192.168.1.99", dst="172.16.0.10")
            / TCP(sport=443, dport=443, flags="PA")
            / Raw(load=b"tls-handshake")
        )

    # Suspicious exfiltration flow to port 4444 (3 packets)
    for i in range(3):
        packets.append(
            eth
            / IP(src="192.168.1.10", dst="10.0.0.5")
            / TCP(sport=50001 + i, dport=4444, flags="PA", seq=100 + i * 50, ack=1)
            / Raw(load=b"flag{pcap_payload_found}")
        )

    pcap_path = tmp_path / "incident_capture.pcap"
    wrpcap(str(pcap_path), packets)
    return pcap_path
