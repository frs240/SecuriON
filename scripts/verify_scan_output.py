"""Verify a `securion code scan --format json` document.

Used by CI to prove that a real engine run produced findings carrying usable
source locations, rather than only that the command exited.

Usage: python scripts/verify_scan_output.py OUT_JSON EXPECTED_FILE
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: verify_scan_output.py OUT_JSON EXPECTED_FILE", file=sys.stderr)
        return 2

    document = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    expected_file = argv[2]

    findings = document.get("findings") or []
    if not findings:
        print("FAIL: expected findings, got none", file=sys.stderr)
        return 1

    for finding in findings:
        location = finding.get("code_location")
        if not location:
            print(f"FAIL: finding without a code_location: {finding.get('title')}", file=sys.stderr)
            return 1
        if location.get("file_path") != expected_file:
            print(f"FAIL: unexpected file_path {location.get('file_path')!r}", file=sys.stderr)
            return 1
        if not location.get("start_line"):
            print(f"FAIL: finding without a start_line: {finding.get('title')}", file=sys.stderr)
            return 1

    tool_runs = document.get("tool_runs") or []
    if not any(run.get("status") == "success" for run in tool_runs):
        print("FAIL: no engine run succeeded", file=sys.stderr)
        return 1

    print(f"OK: {len(findings)} finding(s) with source locations in {expected_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
