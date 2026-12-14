"""TEMPORARY: dump the real help output in short lines so CI logs do not truncate it."""

from __future__ import annotations

from typer.testing import CliRunner

from securion.main import app


def test_dump_help() -> None:
    result = CliRunner().invoke(app, ["mobile", "scan", "--help"])
    lines = result.stdout.splitlines()
    print(f"DUMP lines={len(lines)} apk={'--apk' in result.stdout}", flush=True)
    for index, line in enumerate(lines[:26]):
        # Short numeric chunks so nothing is elided by the log formatter.
        print(f"DUMP {index:02d} [{len(line):03d}] {line[:70]!r}", flush=True)
    assert True
