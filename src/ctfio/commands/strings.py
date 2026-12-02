"""`ctfio strings` command - printable string extraction and Base64/Hex decoding."""

from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path
from typing import Any

from ctfio.output import (
    log_blank,
    log_flag,
    log_header,
    log_info,
    log_success,
    style_bold,
    style_dim,
)
from ctfio.utils import find_flags

BASE64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])"
)
HEX_TOKEN_RE = re.compile(
    r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{8,})(?![0-9a-fA-F])"
)


def _is_plausible_text(data: bytes) -> str | None:
    """Validate decoded bytes so only plausible printable ASCII/UTF-8 text is reported."""
    if len(data) < 4:
        return None
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not all((32 <= ord(ch) <= 126) or ch in ("\t", "\r", "\n") for ch in decoded):
        return None

    stripped = decoded.strip()
    if len(stripped) < 4:
        return None

    alnum_count = sum(1 for ch in stripped if ch.isalnum())
    if alnum_count < 3:
        return None

    safe_chars = sum(
        1 for ch in stripped if ch.isalnum() or ch in " _-{}:./@=!?,'\"()[]+"
    )
    if (safe_chars / len(stripped)) < 0.8:
        return None

    return stripped


def _try_decode_base64(token: str) -> str | None:
    """Attempt to decode a Base64 token and return readable text if valid."""
    if len(token) < 8 or (len(token) % 4) != 0:
        return None
    if len(set(token.rstrip("="))) < 3:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None

    decoded = _is_plausible_text(raw)
    if decoded is None or decoded == token:
        return None
    return decoded


def _try_decode_hex(hex_digits: str) -> str | None:
    """Attempt to decode a Hex token and return readable text if valid."""
    if len(hex_digits) < 8 or (len(hex_digits) % 2) != 0:
        return None
    try:
        raw = bytes.fromhex(hex_digits)
    except ValueError:
        return None

    decoded = _is_plausible_text(raw)
    if decoded is None or decoded == hex_digits:
        return None
    return decoded


def run_strings(
    file_path: Path,
    min_len: int = 4,
    decode: bool = False,
    indent: int = 0,
    show_flags: bool = True,
    show_summary: bool = True,
    show_header: bool = True,
) -> dict[str, Any]:
    """Extract printable strings from a file, optionally decode Base64/Hex, and highlight flags."""
    if min_len < 1:
        min_len = 1

    if show_header:
        log_header("strings")

    detail_indent = indent + 4
    mode_str = "on" if decode else "off"
    meta = style_dim(f"(min-len={min_len}, decode={mode_str})")
    header_label = style_bold(f"Strings: {file_path}")
    log_success(f"{header_label} {meta}", indent=indent)

    raw_bytes = file_path.read_bytes()
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}")
    extracted = [m.decode("ascii") for m in pattern.findall(raw_bytes)]

    decoded_entries: list[dict[str, str]] = []
    seen_decoded: set[tuple[str, str]] = set()
    flag_items: list[tuple[str, str]] = []
    seen_flags: set[str] = set()

    def _record_flag(flag: str, source_label: str) -> None:
        if flag not in seen_flags:
            seen_flags.add(flag)
            flag_items.append((flag, source_label))

    # 1. Print extracted printable strings cleanly indented
    if extracted:
        for text in extracted:
            log_info(text, indent=detail_indent)

            for flag in find_flags(text):
                _record_flag(flag, "plain")

            if not decode:
                continue

            hex_decoded_tokens: set[str] = set()
            for match in HEX_TOKEN_RE.finditer(text):
                raw_token = match.group(0)
                hex_digits = match.group(1)
                decoded_val = _try_decode_hex(hex_digits)
                if decoded_val is not None:
                    hex_decoded_tokens.add(raw_token)
                    key = ("HEX", raw_token)
                    if key not in seen_decoded:
                        seen_decoded.add(key)
                        decoded_entries.append(
                            {"encoding": "HEX", "source": raw_token, "decoded": decoded_val}
                        )
                        for flag in find_flags(decoded_val):
                            _record_flag(flag, "via HEX")

            for match in BASE64_TOKEN_RE.finditer(text):
                token = match.group(0)
                if token in hex_decoded_tokens:
                    continue
                decoded_val = _try_decode_base64(token)
                if decoded_val is not None:
                    key = ("B64", token)
                    if key not in seen_decoded:
                        seen_decoded.add(key)
                        decoded_entries.append(
                            {"encoding": "B64", "source": token, "decoded": decoded_val}
                        )
                        for flag in find_flags(decoded_val):
                            _record_flag(flag, "via B64")
    else:
        log_info(style_dim("(no printable strings matched)"), indent=detail_indent)

    # 2. Print grouped decoded results (Base64 / Hex)
    if decoded_entries:
        log_blank()
        log_success(f"Decoded ({len(decoded_entries)}):", indent=indent, bold_message=True)
        max_decoded_len = min(max(len(e["decoded"]) for e in decoded_entries), 36)
        for entry in decoded_entries:
            tag = f"[{entry['encoding']}]"
            val = entry["decoded"]
            src = style_dim(f"<- {entry['source']}")
            log_success(
                f"{tag} {val:<{max_decoded_len}}  {src}",
                indent=detail_indent,
            )

    # 3. Print grouped flag findings at the bottom so they stand out immediately
    if show_flags and flag_items:
        log_blank()
        for flag, source_label in flag_items:
            log_flag(f"{flag} ({source_label})", indent=indent)

    all_flags = [flag for flag, _ in flag_items]
    if show_summary:
        log_blank()
        log_info(
            style_dim(
                f"Summary: {len(extracted)} strings | {len(decoded_entries)} decoded | {len(all_flags)} flags"
            ),
            indent=indent,
        )

    return {
        "command": "strings",
        "file": str(file_path),
        "min_len": min_len,
        "decode": decode,
        "total_strings": len(extracted),
        "strings": extracted,
        "decoded": decoded_entries,
        "flags": all_flags,
    }
