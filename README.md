# ctfio

`ctfio` is a lightweight Python CLI tool for rapid file and network capture (PCAP) triage in CTF Forensics challenges. Terminal output uses clean, line-based log formatting with simple ANSI colors so results are easy to read, screenshot, and pipe without table borders or box panels.

## Features

- `ctfio scan` — Detects file type (`python-magic`), size, SHA256 digest, Shannon entropy, and raw flag patterns.
- `ctfio strings` — Extracts printable strings with `--min-len`, optionally decodes Base64 (`[B64]`) and Hex (`[HEX]`) candidates via `--decode`, and highlights `flag{`, `CTF{`, and `HTB{` patterns.
- `ctfio extract` — Detects and extracts embedded ZIP or GZIP archives into `ctfio_output/` (with Zip Slip protection), then automatically runs 1-level recursive `scan` and `strings` on extracted artifacts.
- `ctfio pcap` — Analyzes PCAP/PCAPNG captures with `scapy`, ranks the top 5 IP talkers, and inspects payloads on ports above 1024 for flag patterns.
- Global `--json <file>` export supported across all commands while preserving log-style terminal output.
- ANSI color-coded log lines: Green `[+]` (success), Cyan `[?]` (info), Yellow `[!]` (warning), and Red `[FLAG]` (flag findings).

## Prerequisites

- Python 3.9 or newer.
- `pip` for package installation.
- On Linux/macOS, the system `libmagic` library is required by `python-magic` (for example, `sudo apt install libmagic1` on Debian/Ubuntu, or `brew install libmagic` on macOS). On Windows, `python-magic-bin` is installed automatically via `pyproject.toml`.

## Installation

- Clone the repository and enter the project directory:
  ```bash
  git clone https://github.com/Hafidin08/ctfio.git
  cd ctfio
  ```
- Create and activate a virtual environment:
  - Linux / macOS / WSL:
    ```bash
    python3 -m venv .venv
    source .venv/bin/activate
    ```
  - Windows PowerShell:
    ```powershell
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    ```
- Install the package:
  ```bash
  pip install -e .
  ```
- Verify installation:
  ```bash
  ctfio --help
  ```

## Usage

Ready-to-run sample artifacts are included under `examples/`:

- Basic file triage (`scan`):
  ```bash
  ctfio scan examples/evidence.jpg
  ```
- Example terminal output:
  ```text
  ctfio :: scan
  ────────────────────────────────────────────────────────
  [+] Scanning: examples/evidence.jpg
      [?] Type      : JPEG image data, JFIF standard 1.01, ...
      [?] Size      : 4.4 KB
      [+] SHA256    : cfcde3537cfee753e94fde742936892680f6136ef66cfa23ee85f13f0e2884fd
      [!] Entropy   : 7.91 (High - possibly compressed or encrypted)

  [FLAG] Flag pattern found: flag{jpeg_metadata_hint}
  ```
- Printable string extraction with Base64/Hex decoding (`strings`):
  ```bash
  ctfio strings examples/service_debug.log --min-len 4 --decode
  ```
- Embedded archive extraction with 1-level recursive `scan` and `strings` (`extract`):
  ```bash
  ctfio extract examples/evidence.jpg
  ```
- PCAP analysis for top 5 IP talkers and high-port flag payloads (`pcap`):
  ```bash
  ctfio pcap examples/capture.pcap
  ```
- Export structured JSON reports (works before or after any subcommand):
  ```bash
  ctfio --json scan_report.json scan examples/evidence.jpg
  ctfio pcap examples/capture.pcap --json pcap_report.json
  ```

## Running Tests

The automated test suite uses `pytest` and generates isolated temporary artifacts via `tmp_path`.

- Install development dependencies:
  ```bash
  pip install -e ".[dev]"
  ```
- Run tests:
  ```bash
  pytest -v
  ```

## Project Structure

- `pyproject.toml`: package metadata, dependencies, and entry point `ctfio = "ctfio.cli:main"`.
- `src/ctfio/cli.py`: Click CLI commands and global `--json` option.
- `src/ctfio/output.py`: ANSI log-style terminal output formatter.
- `src/ctfio/utils.py`: file type detection, SHA256 hashing, Shannon entropy, flag matching, and JSON export.
- `src/ctfio/commands/`: modular implementations for `scan`, `strings`, `extract`, and `pcap`.
- `examples/`: realistic sample artifacts (`evidence.jpg`, `service_debug.log`, `capture.pcap`) for quick hands-on testing.
- `tests/`: automated `pytest` unit and integration tests.

## Ethical Boundaries

- Use `ctfio` strictly on files, network captures, and environments that you own or have explicit authorization to analyze (such as CTF competitions, forensic training labs, or authorized incident response).
- Do not use this tool to inspect third-party files or network traffic without proper legal permission.
- This project is intended solely for education, CTF Forensics practice, and defensive triage; the authors are not responsible for any misuse.
