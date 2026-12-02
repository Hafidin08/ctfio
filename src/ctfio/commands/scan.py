"""`ctfio scan` command - basic file triage (type, size, SHA256, entropy, flag patterns)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ctfio.output import (
    CYAN,
    GREEN_BOLD,
    YELLOW,
    YELLOW_BOLD,
    log_blank,
    log_flag,
    log_header,
    log_kv,
    log_success,
)
from ctfio.utils import (
    compute_entropy,
    compute_sha256,
    detect_file_type,
    find_flags,
    format_size,
)

HIGH_ENTROPY_THRESHOLD = 7.5
MEDIUM_ENTROPY_THRESHOLD = 6.5


def run_scan(
    file_path: Path,
    indent: int = 0,
    show_flags: bool = True,
    show_header: bool = True,
) -> dict[str, Any]:
    """Run triage scan on the target file and print log-style output."""
    if show_header:
        log_header("scan")

    detail_indent = indent + 4
    log_success(f"Scanning: {file_path}", indent=indent, bold_message=True)

    file_type = detect_file_type(file_path)
    size_bytes = file_path.stat().st_size
    size_human = format_size(size_bytes)
    sha256 = compute_sha256(file_path)
    entropy = compute_entropy(file_path)

    log_kv("[?]", CYAN, "Type", file_type, indent=detail_indent)
    log_kv("[?]", CYAN, "Size", size_human, indent=detail_indent)
    log_kv("[+]", GREEN_BOLD, "SHA256", sha256, indent=detail_indent)

    if entropy >= HIGH_ENTROPY_THRESHOLD:
        entropy_level = "high"
        log_kv(
            "[!]",
            YELLOW_BOLD,
            "Entropy",
            f"{entropy:.2f} (High - possibly compressed or encrypted)",
            indent=detail_indent,
            value_color=YELLOW,
        )
    elif entropy >= MEDIUM_ENTROPY_THRESHOLD:
        entropy_level = "medium"
        log_kv("[?]", CYAN, "Entropy", f"{entropy:.2f} (Medium)", indent=detail_indent)
    else:
        entropy_level = "low"
        log_kv(
            "[?]",
            CYAN,
            "Entropy",
            f"{entropy:.2f} (Low - likely plain text or uncompressed)",
            indent=detail_indent,
        )

    # Quick scan for flag patterns directly in file bytes
    raw_bytes = file_path.read_bytes()
    text_view = raw_bytes.decode("latin-1", errors="ignore")
    flags = find_flags(text_view)
    if show_flags and flags:
        log_blank()
        for flag in flags:
            log_flag(f"Flag pattern found: {flag}", indent=indent)

    return {
        "command": "scan",
        "file": str(file_path),
        "type": file_type,
        "size_bytes": size_bytes,
        "size_human": size_human,
        "sha256": sha256,
        "entropy": round(entropy, 4),
        "entropy_level": entropy_level,
        "flags": flags,
    }
