"""`ctfio extract` command - detect and extract embedded ZIP/GZIP archives."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

from ctfio.commands.scan import run_scan
from ctfio.commands.strings import run_strings
from ctfio.output import (
    log_blank,
    log_flag,
    log_header,
    log_success,
    log_warn,
    style_bold,
    style_dim,
)

ZIP_LOCAL_SIG = b"PK\x03\x04"
ZIP_EOCD_SIG = b"PK\x05\x06"
GZIP_MAGIC = b"\x1f\x8b\x08"


def _safe_target_path(
    base_dir: Path,
    member_name: str,
    used_paths: set[Path],
) -> Path:
    """Sanitize extraction path against Zip Slip and avoid name collisions in a single run."""
    normalized = member_name.replace("\\", "/")
    parts = [p for p in Path(normalized).parts if p not in ("", ".", "..", "/")]
    if not parts:
        parts = ["extracted_file.bin"]

    base_resolved = base_dir.resolve()
    candidate = (base_resolved / Path(*parts)).resolve()
    if base_resolved not in candidate.parents:
        candidate = base_resolved / parts[-1]

    if candidate in used_paths:
        stem = candidate.stem
        suffix = candidate.suffix
        parent = candidate.parent
        idx = 1
        while True:
            alt = parent / f"{stem}_{idx}{suffix}"
            if alt not in used_paths:
                candidate = alt
                break
            idx += 1

    used_paths.add(candidate)
    return candidate


def _in_ranges(offset: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in ranges)


def _open_embedded_zip(data: bytes, offset: int) -> tuple[zipfile.ZipFile, int] | None:
    """Open a ZIP archive starting at `offset`, even when trailing bytes follow it."""
    slice_data = data[offset:]
    try:
        zf = zipfile.ZipFile(io.BytesIO(slice_data))
        if zf.infolist():
            eocd_pos = slice_data.rfind(ZIP_EOCD_SIG)
            if eocd_pos != -1 and eocd_pos + 22 <= len(slice_data):
                comment_len = struct.unpack_from("<H", slice_data, eocd_pos + 20)[0]
                end_offset = offset + eocd_pos + 22 + comment_len
            else:
                end_offset = len(data)
            return zf, end_offset
        zf.close()
    except zipfile.BadZipFile:
        pass

    search_pos = offset + 4
    while True:
        eocd = data.find(ZIP_EOCD_SIG, search_pos)
        if eocd == -1 or eocd + 22 > len(data):
            break
        comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
        end_offset = eocd + 22 + comment_len
        if end_offset <= len(data):
            try:
                zf = zipfile.ZipFile(io.BytesIO(data[offset:end_offset]))
                if zf.infolist():
                    return zf, end_offset
                zf.close()
            except zipfile.BadZipFile:
                pass
        search_pos = eocd + 4

    return None


def _parse_gzip_filename(data: bytes, offset: int) -> str | None:
    """Extract the original filename from a GZIP header (FNAME flag) if present."""
    if offset + 10 > len(data):
        return None
    flg = data[offset + 3]
    pos = offset + 10

    if flg & 0x04:
        if pos + 2 > len(data):
            return None
        xlen = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + xlen

    if flg & 0x08:
        end = data.find(b"\x00", pos)
        if end != -1 and end > pos:
            raw_name = data[pos:end]
            try:
                name = raw_name.decode("utf-8", errors="ignore").strip()
                if name:
                    return Path(name).name
            except Exception:
                return None
    return None


def run_extract(
    file_path: Path,
    output_dir: Path = Path("ctfio_output"),
) -> dict[str, Any]:
    """Detect & extract embedded ZIP/GZIP archives, then run 1-level recursive scan & strings."""
    log_header("extract")
    log_success(f"Source: {file_path}", bold_message=True)
    data = file_path.read_bytes()

    consumed_ranges: list[tuple[int, int]] = []
    used_paths: set[Path] = set()
    extracted_records: list[dict[str, Any]] = []

    # 1. Detect and extract embedded ZIP archives
    search_pos = 0
    while True:
        offset = data.find(ZIP_LOCAL_SIG, search_pos)
        if offset == -1:
            break
        if _in_ranges(offset, consumed_ranges):
            search_pos = offset + 4
            continue

        opened = _open_embedded_zip(data, offset)
        if opened is None:
            search_pos = offset + 4
            continue

        zf, end_offset = opened
        extracted_any = False
        try:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                try:
                    content = zf.read(info)
                except Exception as exc:
                    log_warn(
                        f"Failed to read ZIP entry '{info.filename}' at offset 0x{offset:x}: {exc}",
                        indent=4,
                    )
                    continue

                output_dir.mkdir(parents=True, exist_ok=True)
                dest_path = _safe_target_path(output_dir, info.filename, used_paths)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                dest_path.write_bytes(content)

                extracted_any = True
                try:
                    rel_display = dest_path.relative_to(Path.cwd())
                except ValueError:
                    rel_display = dest_path

                extracted_records.append(
                    {
                        "archive_type": "ZIP",
                        "offset": offset,
                        "member_name": info.filename,
                        "extracted_path": str(rel_display),
                        "_abs_path": dest_path,
                    }
                )
        finally:
            zf.close()

        if extracted_any:
            consumed_ranges.append((offset, end_offset))
            search_pos = end_offset
        else:
            search_pos = offset + 4

    # 2. Detect and extract embedded GZIP streams
    search_pos = 0
    while True:
        offset = data.find(GZIP_MAGIC, search_pos)
        if offset == -1:
            break
        if _in_ranges(offset, consumed_ranges) or offset + 10 > len(data):
            search_pos = offset + 3
            continue

        if (data[offset + 3] & 0xE0) != 0:
            search_pos = offset + 3
            continue

        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            decompressed = decomp.decompress(data[offset:])
            decompressed += decomp.flush()
            if not decomp.eof or len(decompressed) == 0:
                search_pos = offset + 3
                continue
        except zlib.error:
            search_pos = offset + 3
            continue

        consumed_len = len(data) - offset - len(decomp.unused_data)
        end_offset = offset + max(consumed_len, 10)
        consumed_ranges.append((offset, end_offset))

        fname = _parse_gzip_filename(data, offset) or f"gzip_offset_{offset:x}.bin"
        output_dir.mkdir(parents=True, exist_ok=True)
        dest_path = _safe_target_path(output_dir, fname, used_paths)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(decompressed)

        try:
            rel_display = dest_path.relative_to(Path.cwd())
        except ValueError:
            rel_display = dest_path

        extracted_records.append(
            {
                "archive_type": "GZIP",
                "offset": offset,
                "member_name": fname,
                "extracted_path": str(rel_display),
                "_abs_path": dest_path,
            }
        )
        search_pos = end_offset

    if not extracted_records:
        log_warn("No embedded ZIP or GZIP archives found.", indent=4)
        return {
            "command": "extract",
            "file": str(file_path),
            "output_dir": str(output_dir),
            "extracted_count": 0,
            "extracted_files": [],
        }

    # 3. For each extracted file, display extraction line + indented scan & strings (1-level)
    results_json: list[dict[str, Any]] = []
    for rec in extracted_records:
        abs_path: Path = rec.pop("_abs_path")
        display_path = Path(rec["extracted_path"])
        target_for_tools = display_path if display_path.exists() else abs_path

        log_blank()
        meta = style_dim(f"({rec['archive_type']} @ offset 0x{rec['offset']:x})")
        extracted_label = style_bold(f"Extracted: {rec['extracted_path']}")
        log_success(f"{extracted_label} {meta}")

        scan_result = run_scan(
            target_for_tools,
            indent=4,
            show_flags=False,
            show_header=False,
        )
        log_blank()
        strings_result = run_strings(
            target_for_tools,
            min_len=4,
            decode=True,
            indent=4,
            show_flags=False,
            show_summary=False,
            show_header=False,
        )

        combined_flags: list[str] = []
        for flag in scan_result["flags"] + strings_result["flags"]:
            if flag not in combined_flags:
                combined_flags.append(flag)

        if combined_flags:
            log_blank()
            for flag in combined_flags:
                log_flag(f"Flag pattern found: {flag}", indent=4)

        rec["scan"] = scan_result
        rec["strings"] = strings_result
        results_json.append(rec)

    return {
        "command": "extract",
        "file": str(file_path),
        "output_dir": str(output_dir),
        "extracted_count": len(results_json),
        "extracted_files": results_json,
    }
