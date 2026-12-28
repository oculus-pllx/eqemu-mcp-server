"""Shared helper utilities."""

import os
import re
import subprocess
from pathlib import Path

import mysql.connector
from mcp.server.mcpserver.exceptions import ToolError

from .config import DB_CONFIG, DOCS_PATH, MAX_FILE_SIZE, MAX_RESULTS, QUESTS_PATH, SERVER_PATH, SOURCE_PATH
from .secret_files import REFUSED, holds_secrets, known_secrets, secret_name

NO_MATCHES = "No matches found."


def rg_bin() -> str:
    return os.environ.get("RG_PATH", "rg")


def db_conn():
    return mysql.connector.connect(**DB_CONFIG)


def safe_read(path: Path, max_size: int = MAX_FILE_SIZE) -> str:
    """Read a text file, or say why not. Every tool that returns a file's content goes through here."""
    if not path.is_file():
        return f"Error: {path.name} is not a file or does not exist."
    size = path.stat().st_size
    if size > max_size:
        return f"Error: file is {size:,} bytes (limit {max_size:,}). Use a more targeted query."
    if holds_secrets(path):
        return f"Error: {REFUSED}."
    return path.read_text(errors="replace")


def _configured_folders() -> list[Path]:
    return [Path(os.path.realpath(p)) for p in (SOURCE_PATH, QUESTS_PATH, SERVER_PATH, DOCS_PATH) if p]


def resolve_under(base: Path, rel_path: str) -> Path:
    """The real path of rel_path below base. '..' may not leave base; a link may only lead to a configured folder."""
    normed = os.path.normpath(rel_path)
    if normed == ".." or normed.startswith("../") or os.path.isabs(normed):
        raise ToolError("path traversal not allowed")
    asked = base / normed
    if secret_name(normed):
        raise ToolError(REFUSED)
    real = Path(os.path.realpath(asked))
    if not any(real.is_relative_to(folder) for folder in [Path(os.path.realpath(base)), *_configured_folders()]):
        raise ToolError("path traversal not allowed: the link leads outside the configured folders")
    return real


def resolve_source(rel_path: str) -> Path:
    return resolve_under(SOURCE_PATH, rel_path)


def resolve_quests(rel_path: str) -> Path:
    return resolve_under(QUESTS_PATH, rel_path)


def resolve_server(rel_path: str) -> Path:
    return resolve_under(SERVER_PATH, rel_path)


def _run_search(command: list[str]) -> str:
    return subprocess.run(command, capture_output=True, timeout=30, encoding="utf-8", errors="replace").stdout


def ripgrep_search(
    pattern: str,
    search_path: Path,
    file_glob: str = "",
    max_results: int = 50,
    ignore_case: bool = False,
    base: Path | None = None,
) -> str:
    """Search files as "path:line:text" lines, paths relative to base (default: search_path).

    The pattern and the path are single arguments behind "--", so no text can be read as an option of the program.
    Files that hold secrets are left out of the result.
    """
    max_results = max(1, min(max_results, MAX_RESULTS))
    options = ["--no-config", "--no-heading", "--with-filename", "--null", "--line-number", "--color=never",
               f"--max-count={max_results}"]
    fallback = ["-rnHZ"]
    if ignore_case:
        options.append("--ignore-case")
        fallback.append("-i")
    if file_glob:
        glob = file_glob if "/" not in file_glob or file_glob.startswith("**/") else "**/" + file_glob
        options.append(f"--glob={glob}")
        fallback.append(f"--include={file_glob}")
    real = os.path.realpath(search_path)
    text = ["--", pattern, real]

    try:
        output = _run_search([rg_bin(), *options, *text])
    except FileNotFoundError:
        output = _run_search(["grep", *fallback, *text])

    root = os.path.realpath(base or search_path) + "/"
    known = known_secrets()
    hidden: dict[str, bool] = {}
    lines: list[str] = []
    for line in output.split("\n"):
        name, separator, match = line.partition("\0")
        if not separator:  # not a match, such as "Binary file x matches"
            continue
        if name not in hidden:
            hidden[name] = holds_secrets(Path(name), known)
        if not hidden[name]:
            lines.append(f"{name.removeprefix(root)}:{match}")
            if len(lines) == max_results:
                break
    return "\n".join(lines) or NO_MATCHES


def sanitize_table_name(table: str) -> str:
    if not re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', table):
        raise ValueError("Invalid table name")
    return table
