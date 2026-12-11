"""Structured logging with secret redaction (THREAT_MODEL_AND_SAFETY.md section 5)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from securion.evidence.redact import Redactor, install_redaction_filter

_LOGGER_NAME = "securion"
_configured = False


def configure_logging(
    level: str = "INFO",
    *,
    redact: bool = True,
    log_file: Path | None = None,
    force: bool = False,
) -> Redactor:
    """Attach a redacting handler to the SecuriON logger and return the redactor."""
    global _configured
    logger = logging.getLogger(_LOGGER_NAME)
    redactor = Redactor()

    if _configured and not force:
        return redactor

    logger.handlers.clear()
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))

    for handler in handlers:
        handler.setFormatter(formatter)
        if redact:
            handler.addFilter(install_redaction_filter(redactor))
        logger.addHandler(handler)

    _configured = True
    return redactor


def get_logger(name: str = "") -> logging.Logger:
    """Return a child of the SecuriON logger."""
    return logging.getLogger(f"{_LOGGER_NAME}.{name}" if name else _LOGGER_NAME)
