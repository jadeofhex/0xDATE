"""Structured logging for 0xDATE.

- Console: rich handler, level controlled by --verbose/--quiet/--debug.
- File: rotating-ish JSON-lines-ish log under logs/ (plain text with timestamps,
  secrets are redacted by the Evidence/model layer before they ever get here).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

from rich.logging import RichHandler

from zeroxdate.config import LOGS_DIR

LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
DATE_FORMAT = "%H:%M:%S"

_configured = False


def _secret_filter(record: logging.LogRecord) -> bool:
    """Best-effort scrub of obvious secrets from log messages."""
    import re

    msg = record.getMessage()
    if re.search(r"(?i)(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*\S{6,}", msg):
        record.msg = re.sub(
            r"(?i)(api[_-]?key|token|secret|password|authorization)(\s*[:=]\s*)\S{6,}",
            r"\1\2[REDACTED]",
            record.msg,
        )
        record.args = ()
    return True


def setup_logging(
    verbose: bool = False,
    quiet: bool = False,
    debug: bool = False,
    log_file: Optional[str] = None,
) -> logging.Logger:
    """Console logging defaults to WARNING: the terminal UI (console_ui) owns
    the visible output (tools, findings, stages). -v adds INFO log lines;
    the file log always captures full DEBUG detail."""
    global _configured
    root = logging.getLogger("zeroxdate")
    root.handlers.clear()
    root.propagate = False

    if debug:
        level = logging.DEBUG
    elif verbose:
        level = logging.INFO
    else:
        level = logging.WARNING  # quiet and default: minimal console noise

    root.setLevel(max(level, logging.DEBUG))  # root keeps DEBUG for the file handler

    if not quiet:
        rich_handler = RichHandler(
            rich_tracebacks=True,
            show_path=debug,
            log_time_format=DATE_FORMAT,
            omit_repeated_times=False,
        )
        rich_handler.setLevel(level)
        rich_handler.setFormatter(logging.Formatter("%(message)s", datefmt=DATE_FORMAT))
        root.addHandler(rich_handler)

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    file_path = Path(log_file) if log_file else LOGS_DIR / "0xdate.log"
    try:
        file_handler = logging.FileHandler(file_path, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)  # file always gets full detail
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt="%Y-%m-%d %H:%M:%S"))
        file_handler.addFilter(_secret_filter)
        root.addHandler(file_handler)
    except OSError:
        pass  # logging to file is best-effort

    _configured = True
    return root


def get_logger(name: str) -> logging.Logger:
    if not _configured:
        setup_logging()
    logger = logging.getLogger(f"zeroxdate.{name}")
    return logger