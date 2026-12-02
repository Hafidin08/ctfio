"""Shared utilities for file analysis, hashing, entropy, flag matching, and JSON export."""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

from ctfio.output import log_blank, log_success, log_warn

# Standard CTF flag patterns: flag{...}, CTF{...}, HTB{...}
FLAG_PATTERN_FULL = re.compile(
    r"(?:flag|CTF|HTB)\{[^}\x00-\x1f\x7f-\xff]{1,256}\}",
    re.IGNORECASE,
)
FLAG_PATTERN_PREFIX = re.compile(
    r"(?:flag|CTF|HTB)\{[^\x00-\x1f\x7f-\xff]{0,128}",
    re.IGNORECASE,
)

# Fallback magic signatures if libmagic is unavailable on the host system
_FALLBACK_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\xff\xd8\xff", "JPEG image data"),
    (b"\x89PNG\r\n\x1a\n", "PNG image data"),
    (b"GIF87a", "GIF image data (87a)"),
    (b"GIF89a", "GIF image data (89a)"),
    (b"PK\x03\x04", "Zip archive data"),
    (b"\x1f\x8b\x08", "gzip compressed data"),
    (b"%PDF-", "PDF document"),
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/DOS executable"),
    (b"\xd4\xc3\xb2\xa1", "pcap capture file (little-endian)"),
    (b"\xa1\xb2\xc3\xd4", "pcap capture file (big-endian)"),
    (b"\x0a\x0d\x0d\x0a", "pcapng capture file"),
]


def find_flags(text: str) -> list[str]:
    """Search for flag patterns (flag{, CTF{, HTB{) in text and return unique matches."""
    matches = FLAG_PATTERN_FULL.findall(text)
    if not matches:
        matches = FLAG_PATTERN_PREFIX.findall(text)
    seen: set[str] = set()
    unique: list[str] = []
    for match in matches:
        if match not in seen:
            seen.add(match)
            unique.append(match)
    return unique


def format_size(num_bytes: int) -> str:
    """Format a byte count into a human-readable size string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 ** 2:
        return f"{num_bytes / 1024:.1f} KB"
    if num_bytes < 1024 ** 3:
        return f"{num_bytes / (1024 ** 2):.1f} MB"
    return f"{num_bytes / (1024 ** 3):.2f} GB"


def compute_sha256(file_path: Path) -> str:
    """Compute the SHA256 digest of a file."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_entropy(file_path: Path) -> float:
    """Compute Shannon entropy (0.0 - 8.0) of a file's raw bytes."""
    counts = [0] * 256
    total = 0
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            total += len(chunk)
            for byte in chunk:
                counts[byte] += 1

    if total == 0:
        return 0.0

    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def detect_file_type(file_path: Path) -> str:
    """Detect file type using python-magic with a lightweight header fallback."""
    try:
        import magic  # type: ignore

        try:
            detected = magic.from_file(str(file_path))
            if detected:
                return str(detected)
        except Exception:
            with file_path.open("rb") as f:
                head = f.read(4096)
            detected = magic.from_buffer(head)
            if detected:
                return str(detected)
    except Exception as exc:
        log_warn(f"python-magic unavailable/failed ({exc}); using fallback detection.")

    with file_path.open("rb") as f:
        head = f.read(512)
    if not head:
        return "empty"
    for sig, label in _FALLBACK_SIGNATURES:
        if head.startswith(sig):
            return label
    if all(b in (9, 10, 13) or 32 <= b <= 126 for b in head):
        return "ASCII text"
    return "data"


def save_json(output_path: str | Path, payload: dict[str, Any]) -> Path:
    """Save structured analysis results to a JSON file."""
    dest = Path(output_path)
    if dest.parent and not dest.parent.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    log_blank()
    log_success(f"JSON output saved to: {dest}")
    return dest
