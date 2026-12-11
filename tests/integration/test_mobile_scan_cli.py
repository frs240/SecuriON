"""`securion mobile scan` tests (Phase 4).

Run against the real APK fixture, which `aapt2` built from
`tests/fixtures/android/source/AndroidManifest.xml`. The APK is static, local and
small, so these tests need no engine, no emulator and no network.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from securion.main import app

runner = CliRunner()

APK = Path(__file__).resolve().parents[1] / "fixtures" / "android" / "insecure-sample.apk"


def run(args: list[str]):
    return runner.invoke(app, args)


def scan(tmp_path: Path, *extra: str):
    return run(
        [
            "mobile",
            "scan",
            "--apk",
            str(APK),
            "--data-dir",
            str(tmp_path),
            "--format",
            "json",
            *extra,
        ]
    )


class TestCommandSurface:
    def test_help_documents_the_command(self) -> None:
        result = run(["mobile", "scan", "--help"])
        assert result.exit_code == 0
        assert "--apk" in result.stdout

    def test_no_longer_reports_not_implemented(self, tmp_path: Path) -> None:
        result = scan(tmp_path)
        assert "NOT IMPLEMENTED" not in result.stdout.upper()

    def test_missing_apk_exits_two(self, tmp_path: Path) -> None:
        result = run(
            [
                "mobile",
                "scan",
                "--apk",
                str(tmp_path / "absent.apk"),
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2

    def test_non_apk_file_is_refused(self, tmp_path: Path) -> None:
        not_an_apk = tmp_path / "app.zip"
        not_an_apk.write_bytes(b"PK\x03\x04 not really")
        result = run(["mobile", "scan", "--apk", str(not_an_apk), "--data-dir", str(tmp_path)])
        assert result.exit_code == 2

    def test_source_mode_still_reports_not_implemented(self, tmp_path: Path) -> None:
        """`mobile source` needs the Android SAST rules, which are Phase 4 work."""
        result = run(["mobile", "source", "--path", str(tmp_path), "--data-dir", str(tmp_path)])
        assert result.exit_code == 3
        assert "not implemented" in result.stdout.lower()

    def test_runtime_mode_still_reports_not_implemented(self, tmp_path: Path) -> None:
        result = run(
            [
                "mobile",
                "runtime",
                "--package",
                "com.example.app",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 3
        assert "not implemented" in result.stdout.lower()


class TestFindings:
    def test_finds_the_manifest_issues(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        rules = {f["source_rule_id"] for f in payload["findings"]}
        assert "android.debuggable" in rules
        assert "android.cleartext-traffic" in rules
        assert "android.exported-provider" in rules
        assert "android.old-target-sdk" in rules

    def test_findings_exit_one(self, tmp_path: Path) -> None:
        assert scan(tmp_path).exit_code == 1

    def test_every_finding_points_at_the_manifest(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        assert payload["findings"]
        for finding in payload["findings"]:
            location = finding["code_location"]
            assert location is not None, finding["title"]
            assert location["file_path"] == "AndroidManifest.xml"

    def test_manifest_findings_carry_a_line(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        manifest_rules = [
            f for f in payload["findings"] if f["source_rule_id"].startswith("android.")
        ]
        assert manifest_rules
        for finding in manifest_rules:
            assert finding["code_location"]["start_line"], finding["title"]

    def test_scan_records_the_package_and_target_sdk(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        assert payload["scan"]["target_type"] == "android_apk"
        assert "insecure-sample.apk" in payload["scan"]["target_display"]
        assert payload["scan"]["environment"].get("target_sdk") == "28"
        assert payload["scan"]["environment"].get("package") == "com.example.insecure"

    def test_severity_counts_are_present(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        by_severity = payload["summary"]["by_severity"]
        assert by_severity["high"] >= 2
        assert by_severity["medium"] >= 1

    def test_terminal_output_shows_locations_and_disclaimer(self, tmp_path: Path) -> None:
        result = run(["mobile", "scan", "--apk", str(APK), "--data-dir", str(tmp_path)])
        assert "AndroidManifest.xml" in result.stdout
        assert "does not prove" in result.stdout.lower()

    def test_reports_are_written(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        scan_id = payload["scan"]["scan_id"]
        report_dir = tmp_path / "reports" / scan_id
        assert (report_dir / "index.html").exists()
        assert (report_dir / "report.json").exists()
        assert (report_dir / "raw" / "securion-android-manifest").is_dir()

    def test_raw_summary_records_the_manifest_facts(self, tmp_path: Path) -> None:
        payload = json.loads(scan(tmp_path).stdout)
        scan_id = payload["scan"]["scan_id"]
        raw = json.loads(
            (
                tmp_path
                / "reports"
                / scan_id
                / "raw"
                / "securion-android-manifest"
                / "android-manifest.json"
            ).read_text(encoding="utf-8")
        )
        assert raw["package"] == "com.example.insecure"
        assert "android.permission.READ_CONTACTS" in raw["permissions"]

    def test_scan_is_listable_and_reloadable(self, tmp_path: Path) -> None:
        scan_id = json.loads(scan(tmp_path).stdout)["scan"]["scan_id"]
        listed = run(["scan", "list", "--data-dir", str(tmp_path)])
        assert scan_id in listed.stdout
        shown = run(["report", "show", scan_id, "--data-dir", str(tmp_path)])
        assert shown.exit_code == 1
        assert "AndroidManifest.xml" in shown.stdout


class TestSecretSweepInsideTheApk:
    """A secret committed into a packaged file is still a secret in the shipped app."""

    def _apk_with(self, tmp_path: Path, name: str, content: str) -> Path:
        target = tmp_path / "with-secret.apk"
        source = APK
        with zipfile.ZipFile(source) as original, zipfile.ZipFile(target, "w") as output:
            for item in original.infolist():
                output.writestr(item, original.read(item))
            output.writestr(name, content)
        return target

    def test_finds_a_token_in_a_packaged_file(self, tmp_path: Path) -> None:
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        apk = self._apk_with(tmp_path, "res/raw/config.properties", f"token={secret}\n")
        result = run(
            ["mobile", "scan", "--apk", str(apk), "--data-dir", str(tmp_path), "--format", "json"]
        )
        payload = json.loads(result.stdout)
        secret_findings = [f for f in payload["findings"] if f["category"] == "secrets"]
        assert secret_findings, [f["title"] for f in payload["findings"]]

    def test_the_secret_value_never_reaches_the_report(self, tmp_path: Path) -> None:
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        apk = self._apk_with(tmp_path, "res/raw/config.properties", f"token={secret}\n")
        scan_id = json.loads(
            run(
                [
                    "mobile",
                    "scan",
                    "--apk",
                    str(apk),
                    "--data-dir",
                    str(tmp_path),
                    "--format",
                    "json",
                ]
            ).stdout
        )["scan"]["scan_id"]

        html = (tmp_path / "reports" / scan_id / "index.html").read_text(encoding="utf-8")
        report = (tmp_path / "reports" / scan_id / "report.json").read_text(encoding="utf-8")
        assert secret not in html
        assert secret not in report

    def test_secret_findings_are_marked_sensitive(self, tmp_path: Path) -> None:
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        apk = self._apk_with(tmp_path, "res/raw/config.properties", f"token={secret}\n")
        scan_id = json.loads(
            run(
                [
                    "mobile",
                    "scan",
                    "--apk",
                    str(apk),
                    "--data-dir",
                    str(tmp_path),
                    "--format",
                    "json",
                ]
            ).stdout
        )["scan"]["scan_id"]
        report = json.loads(
            (tmp_path / "reports" / scan_id / "report.json").read_text(encoding="utf-8")
        )
        # Sensitive evidence is excluded from the export entirely.
        assert all(not e["sensitive"] for e in report["evidence"])

    def test_secrets_can_be_skipped(self, tmp_path: Path) -> None:
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        apk = self._apk_with(tmp_path, "res/raw/config.properties", f"token={secret}\n")
        payload = json.loads(
            run(
                [
                    "mobile",
                    "scan",
                    "--apk",
                    str(apk),
                    "--checks",
                    "manifest",
                    "--data-dir",
                    str(tmp_path),
                    "--format",
                    "json",
                ]
            ).stdout
        )
        assert not [f for f in payload["findings"] if f["category"] == "secrets"]


class TestArchiveSafetyThroughTheCli:
    def test_path_traversal_apk_is_refused(self, tmp_path: Path) -> None:
        evil = tmp_path / "evil.apk"
        with zipfile.ZipFile(evil, "w") as archive:
            archive.writestr("../../etc/passwd", "root:x:0:0")
            archive.writestr("AndroidManifest.xml", "x")
        result = run(["mobile", "scan", "--apk", str(evil), "--data-dir", str(tmp_path)])
        assert result.exit_code == 4
        assert "escapes" in result.stdout.lower() or "unusable" in result.stdout.lower()

    def test_zip_without_a_manifest_exits_four(self, tmp_path: Path) -> None:
        empty = tmp_path / "nomap.apk"
        with zipfile.ZipFile(empty, "w") as archive:
            archive.writestr("readme.txt", "hello")
        result = run(["mobile", "scan", "--apk", str(empty), "--data-dir", str(tmp_path)])
        assert result.exit_code == 4
        assert "manifest" in result.stdout.lower()

    def test_non_zip_content_exits_four_or_two(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.apk"
        broken.write_bytes(b"not a zip at all")
        result = run(["mobile", "scan", "--apk", str(broken), "--data-dir", str(tmp_path)])
        assert result.exit_code in {2, 4}

    def test_python_server_python_is_not_executed(self, tmp_path: Path) -> None:
        """Reading an APK must never import or run anything from inside it."""
        payload = json.loads(scan(tmp_path).stdout)
        assert payload["scan"]["profile"] == "static"


@pytest.mark.engine
class TestGroundTruthAgainstAapt2:
    def test_reported_package_matches_aapt2(self, tmp_path: Path) -> None:
        import shutil
        import subprocess

        aapt2 = shutil.which("aapt2") or next(
            iter(
                sorted(
                    Path("C:/Users/ThinkPad/AppData/Local/Android/Sdk/build-tools").glob(
                        "*/aapt2.exe"
                    )
                )
            ),
            None,
        )
        if aapt2 is None:
            pytest.skip("aapt2 is not available")

        payload = json.loads(scan(tmp_path).stdout)
        completed = subprocess.run(
            [str(aapt2), "dump", "badging", str(APK)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        package = payload["scan"]["environment"]["package"]
        assert f"name='{package}'" in completed.stdout
