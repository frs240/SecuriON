"""TEMPORARY probe: report the geometry CI actually renders help with."""

from __future__ import annotations

import os
import sys

from typer import rich_utils
from typer.testing import CliRunner

from securion.main import app


def test_geometry_probe() -> None:
    console = rich_utils._get_rich_console()
    print(f"PROBE TERM={os.environ.get('TERM')!r} COLUMNS={os.environ.get('COLUMNS')!r}")
    print(
        f"PROBE stdout_tty={sys.stdout.isatty()} console={console.size} legacy={console.legacy_windows}"
    )
    print(f"PROBE floor_flag={getattr(rich_utils, '_securion_width_floor', None)}")
    result = CliRunner().invoke(app, ["mobile", "scan", "--help"])
    lines = result.stdout.splitlines()
    print(f"PROBE lines={len(lines)} apk={'--apk' in result.stdout}")
    for index, line in enumerate(lines[:6]):
        print(f"PROBE {index:02d} len={len(line):03d} {line[:60]!r}")
    sys.stdout.flush()
    assert True
