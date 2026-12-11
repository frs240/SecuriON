"""Exercise `securion mobile scan` against the APK fixture, in CI.

Asserts the scan reads the compiled manifest and produces located findings, so a
regression in the AXML parser or the manifest checks fails the build rather than
quietly returning nothing.

Run: python scripts/verify_android_scan.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APK = ROOT / "tests" / "fixtures" / "android" / "insecure-sample.apk"

#: Rules the fixture's manifest must trigger.
EXPECTED_RULES = {
    "android.debuggable",
    "android.cleartext-traffic",
    "android.exported-provider",
    "android.old-target-sdk",
    "android.allow-backup",
}


def main() -> int:
    if not APK.exists():
        print(f"FAIL: fixture missing: {APK}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as work:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "securion.cli",
                "mobile",
                "scan",
                "--apk",
                str(APK),
                "--data-dir",
                str(Path(work) / "data"),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if not completed.stdout.strip():
            print(f"no output (exit {completed.returncode})", file=sys.stderr)
            print(completed.stderr, file=sys.stderr)
            return 1
        document = json.loads(completed.stdout)

    findings = document["findings"]
    rules = {f["source_rule_id"] for f in findings}

    problems: list[str] = []
    missing = EXPECTED_RULES - rules
    if missing:
        problems.append(f"missing expected findings: {sorted(missing)}")
    if not findings:
        problems.append("scan produced no findings at all")
    for finding in findings:
        location = finding.get("code_location")
        if not location or location.get("file_path") != "AndroidManifest.xml":
            problems.append(f"finding without a manifest location: {finding['title']}")
            break
    manifest_findings = [f for f in findings if f["source_rule_id"].startswith("android.")]
    if not all(f["code_location"]["start_line"] for f in manifest_findings):
        problems.append("a manifest finding has no line number")
    if document["scan"]["environment"].get("package") != "com.example.insecure":
        problems.append("scan did not record the package name")
    if completed.returncode not in (0, 1):
        problems.append(f"unexpected exit code: {completed.returncode}")

    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(findings)} finding(s) from the APK fixture, "
        f"package {document['scan']['environment'].get('package')}, "
        f"targetSdk {document['scan']['environment'].get('target_sdk')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
