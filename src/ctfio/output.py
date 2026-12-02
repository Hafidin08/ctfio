"""Log-style terminal output formatter with simple ANSI colors and typography."""

from __future__ import annotations

import os
import sys

# Simple ANSI styling codes (no rich/box panels)
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
GREEN_BOLD = "\033[1;32m"
YELLOW = "\033[33m"
YELLOW_BOLD = "\033[1;33m"
RED_BOLD = "\033[1;31m"
CYAN = "\033[36m"
CYAN_BOLD = "\033[1;36m"

_ANSI_INITIALIZED = False


def _enable_windows_ansi() -> None:
    """Enable Virtual Terminal ANSI support on Windows consoles."""
    global _ANSI_INITIALIZED
    if _ANSI_INITIALIZED:
        return
    _ANSI_INITIALIZED = True

    if os.name != "nt":
        return

    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        for std_handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(std_handle_id)
            if handle in (0, -1):
                continue
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _use_color() -> bool:
    """Check whether ANSI colors should be emitted."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    _enable_windows_ansi()
    return True


def _rule_char() -> str:
    """Use thin Unicode rule when stdout supports UTF-8, otherwise ASCII hyphen."""
    encoding = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "\u2500" if "utf" in encoding else "-"


def _format_line(
    prefix: str,
    color: str,
    message: str,
    indent: int = 0,
    color_full: bool = False,
    bold_message: bool = False,
) -> str:
    pad = " " * indent
    if not _use_color():
        return f"{pad}{prefix} {message}"
    if color_full:
        return f"{pad}{color}{prefix} {message}{RESET}"
    if bold_message:
        return f"{pad}{color}{prefix}{RESET} {BOLD}{message}{RESET}"
    return f"{pad}{color}{prefix}{RESET} {message}"


def style_dim(text: str) -> str:
    """Wrap secondary text in dim ANSI styling when colors are enabled."""
    if not _use_color():
        return text
    return f"{DIM}{text}{RESET}"


def style_bold(text: str) -> str:
    """Wrap emphasized text in bold ANSI styling when colors are enabled."""
    if not _use_color():
        return text
    return f"{BOLD}{text}{RESET}"


def log_blank() -> None:
    """Print an empty line for visual section separation."""
    print()


def log_header(command_name: str, width: int = 56) -> None:
    """Print a clean, lightweight command header with a thin divider (no box)."""
    rule = _rule_char() * width
    if not _use_color():
        print(f"ctfio :: {command_name}")
        print(rule)
        return
    print(f"{CYAN_BOLD}ctfio{RESET} {DIM}::{RESET} {BOLD}{command_name}{RESET}")
    print(f"{DIM}{rule}{RESET}")


def log_kv(
    prefix: str,
    color: str,
    label: str,
    value: str,
    indent: int = 4,
    label_width: int = 9,
    value_color: str = "",
) -> None:
    """Print an aligned key-value log line with dim label and clear value."""
    pad = " " * indent
    padded_label = f"{label:<{label_width}}"
    if not _use_color():
        print(f"{pad}{prefix} {padded_label} : {value}")
        return
    styled_val = f"{value_color}{value}{RESET}" if value_color else value
    print(f"{pad}{color}{prefix}{RESET} {DIM}{padded_label} :{RESET} {styled_val}")


def log_success(message: str, indent: int = 0, bold_message: bool = False) -> None:
    """Print a success message with a Green [+] prefix."""
    print(
        _format_line(
            "[+]",
            GREEN_BOLD,
            message,
            indent=indent,
            bold_message=bold_message,
        )
    )


def log_info(message: str, indent: int = 0) -> None:
    """Print an informational message with a Cyan [?] prefix."""
    print(_format_line("[?]", CYAN, message, indent=indent))


def log_warn(message: str, indent: int = 0) -> None:
    """Print a warning message with a Yellow [!] prefix."""
    print(_format_line("[!]", YELLOW_BOLD, message, indent=indent))


def log_flag(message: str, indent: int = 0) -> None:
    """Print a flag finding with a Red [FLAG] prefix."""
    print(_format_line("[FLAG]", RED_BOLD, message, indent=indent, color_full=True))


def log_error(message: str) -> None:
    """Print an error message to stderr with a Yellow [!] prefix."""
    print(_format_line("[!]", YELLOW_BOLD, f"Error: {message}"), file=sys.stderr)
