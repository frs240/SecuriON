"""Temporary: report the console geometry CI actually sees. Removed after use."""

from __future__ import annotations

import os
import sys

from typer import rich_utils
from typer.testing import CliRunner

from securion.main import app


def test_report_geometry() -> None:
    console = rich_utils._get_rich_console()
    print(
        "DIAG width=", console.width,
        "size=", console.size,
        "floor=", getattr(rich_utils, "_securion_width_floor", None),
        "COLUMNS=", os.environ.get("COLUMNS"),
        "TERM=", os.environ.get("TERM"),
        "isatty=", sys.stdout.isatty(),
        file=sys.stderr,
    )
    result = CliRunner().invoke(app, ["mobile", "scan", "--help"])
    print("DIAG --apk=", "--apk" in result.stdout,
          "widths=", sorted({len(line) for line in result.stdout.splitlines()})[:5],
          file=sys.stderr)
    assert True
