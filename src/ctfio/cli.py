"""Click CLI entry point for ctfio."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import click

from ctfio import __version__
from ctfio.commands.extract import run_extract
from ctfio.commands.pcap import run_pcap
from ctfio.commands.scan import run_scan
from ctfio.commands.strings import run_strings
from ctfio.output import log_error
from ctfio.utils import save_json


def _resolve_json_path(ctx: click.Context, local_json: str | None) -> str | None:
    """Resolve --json from either the subcommand or the global CLI group."""
    if local_json:
        return local_json
    if isinstance(ctx.obj, dict):
        return ctx.obj.get("json_file")
    return None


def _finalize_result(ctx: click.Context, local_json: str | None, result: dict[str, Any]) -> None:
    json_path = _resolve_json_path(ctx, local_json)
    if json_path:
        save_json(json_path, result)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--json",
    "json_file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Save analysis results to a JSON file (terminal output stays log-style).",
)
@click.version_option(version=__version__, prog_name="ctfio")
@click.pass_context
def main(ctx: click.Context, json_file: str | None) -> None:
    """ctfio - File and network triage CLI for CTF Forensics."""
    ctx.ensure_object(dict)
    ctx.obj["json_file"] = json_file


@main.command("scan")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--json",
    "json_file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Save analysis results to a JSON file.",
)
@click.pass_context
def cmd_scan(ctx: click.Context, file_path: Path, json_file: str | None) -> None:
    """Detect file type, size, SHA256, entropy, and raw flag patterns."""
    try:
        result = run_scan(file_path)
        _finalize_result(ctx, json_file, result)
    except Exception as exc:
        log_error(str(exc))
        ctx.exit(1)


@main.command("strings")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--min-len",
    default=4,
    show_default=True,
    type=click.IntRange(min=1),
    help="Minimum length of extracted printable strings.",
)
@click.option(
    "--decode",
    is_flag=True,
    default=False,
    help="Attempt automatic Base64 and Hex decoding.",
)
@click.option(
    "--json",
    "json_file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Save analysis results to a JSON file.",
)
@click.pass_context
def cmd_strings(
    ctx: click.Context,
    file_path: Path,
    min_len: int,
    decode: bool,
    json_file: str | None,
) -> None:
    """Extract printable strings, decode Base64/Hex, and highlight flags."""
    try:
        result = run_strings(file_path, min_len=min_len, decode=decode)
        _finalize_result(ctx, json_file, result)
    except Exception as exc:
        log_error(str(exc))
        ctx.exit(1)


@main.command("extract")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--output",
    "output_dir",
    default="ctfio_output",
    show_default=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Destination directory for extracted files.",
)
@click.option(
    "--json",
    "json_file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Save analysis results to a JSON file.",
)
@click.pass_context
def cmd_extract(
    ctx: click.Context,
    file_path: Path,
    output_dir: Path,
    json_file: str | None,
) -> None:
    """Detect and extract embedded ZIP/GZIP archives, then run 1-level scan & strings."""
    try:
        result = run_extract(file_path, output_dir=output_dir)
        _finalize_result(ctx, json_file, result)
    except Exception as exc:
        log_error(str(exc))
        ctx.exit(1)


@main.command("pcap")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--json",
    "json_file",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Save analysis results to a JSON file.",
)
@click.pass_context
def cmd_pcap(ctx: click.Context, file_path: Path, json_file: str | None) -> None:
    """Analyze PCAP for top 5 IP talkers and flag payloads on ports > 1024."""
    try:
        result = run_pcap(file_path)
        _finalize_result(ctx, json_file, result)
    except Exception as exc:
        log_error(str(exc))
        ctx.exit(1)


if __name__ == "__main__":
    main()
