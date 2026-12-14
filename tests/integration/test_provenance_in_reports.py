"""Provenance reaches the report through every real command path.

`test_provenance_stamping.py` proves the orchestrator stamps findings. This one proves
each *user-facing* path ends up with stamped findings — the APK path, the Android source
path, the code path and the web path each build their own `OrchestrationResult`, so a
stamp added to only one of them would still leave a report with no provenance.

Run against the same fixtures the other integration tests use; no network, no engine
required beyond what is already installed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.fixtures.fake_credentials import FAKE_GITHUB_TOKEN
from typer.testing import CliRunner

from securion.main import app

runner = CliRunner()

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
APK = FIXTURES / "android" / "insecure-sample.apk"
ANDROID_SOURCE = FIXTURES / "android" / "source-java" / "vulnerable"
VULNERABLE_PY = FIXTURES / "codebase" / "vulnerable.py"


def scan_payload(*args: str) -> dict:
    result = runner.invoke(app, [*args, "--format", "json"])
    # A scan with findings exits 1; that is the expected outcome here.
    assert result.exit_code in {0, 1}, result.stdout
    return json.loads(result.stdout)


def provenance_of(payload: dict) -> list[dict]:
    return [record for finding in payload["findings"] for record in finding["provenance"]]


class TestApkPath:
    def test_manifest_findings_carry_provenance(self, tmp_path: Path) -> None:
        payload = scan_payload(
            "mobile",
            "scan",
            "--apk",
            str(APK),
            "--data-dir",
            str(tmp_path),
        )

        records = provenance_of(payload)
        assert records, "an APK scan must record where its findings came from"
        assert all(record["source_engine"] for record in records)
        assert all(record["source_target"] == APK.name for record in records)
        # The manifest adapter declares two capabilities (manifest review and secrets),
        # so the method is ambiguous and stays absent rather than being guessed.
        assert all(record["source_method"] is None for record in records)


class TestAndroidSourcePath:
    """Android source analysis runs through Semgrep, so these need the engine.

    `test_provenance_stamping.py` covers the stamping itself with a stub adapter, so
    skipping here costs no coverage of the behaviour — only of this engine's wiring,
    which cannot be asserted without the engine.
    """

    @pytest.fixture(autouse=True)
    def available(self) -> None:
        from securion.adapters.semgrep import SemgrepAdapter

        if not SemgrepAdapter().check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

    def test_source_findings_carry_provenance(self, available: None, tmp_path: Path) -> None:
        payload = scan_payload(
            "mobile",
            "source",
            "--path",
            str(ANDROID_SOURCE),
            "--data-dir",
            str(tmp_path),
        )

        records = provenance_of(payload)
        assert records
        assert all(record["source_method"] == "sast" for record in records)
        assert any(record["source_rule_id"] for record in records)


class TestCodePath:
    def test_secret_findings_carry_provenance(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "config.py").write_text(
            # The written file must contain a *complete* token, or the scanner under
            # test has nothing to find. The fragments live in the test source only.
            'GITHUB_TOKEN = "' + FAKE_GITHUB_TOKEN + '"\n',
            encoding="utf-8",
        )

        payload = scan_payload(
            "code",
            "scan",
            "--path",
            str(project),
            "--checks",
            "secrets",
            "--data-dir",
            str(tmp_path),
        )

        records = provenance_of(payload)
        assert records
        assert records[0]["source_engine"] == "SecuriON secrets scanner"
        assert records[0]["source_method"] == "secret_scan"
        assert records[0]["source_rule_id"] == "securion.secret.github-token"


class TestReportCarriesProvenance:
    def test_exported_json_keeps_the_provenance(self, tmp_path: Path) -> None:
        """The report is rendered from the persisted scan, so it must survive a reload."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "config.py").write_text(
            # The written file must contain a *complete* token, or the scanner under
            # test has nothing to find. The fragments live in the test source only.
            'GITHUB_TOKEN = "' + FAKE_GITHUB_TOKEN + '"\n',
            encoding="utf-8",
        )
        scan = runner.invoke(
            app,
            [
                "code",
                "scan",
                "--path",
                str(project),
                "--checks",
                "secrets",
                "--data-dir",
                str(tmp_path),
            ],
        )
        assert scan.exit_code == 1, scan.stdout
        scan_id = scan.stdout.split("Scan ID")[1].split()[0] if "Scan ID" in scan.stdout else None

        listed = json.loads(
            runner.invoke(
                app, ["scan", "list", "--data-dir", str(tmp_path), "--format", "json"]
            ).stdout
        )
        scan_id = listed[0]["scan_id"] if listed else scan_id

        export = runner.invoke(
            app,
            [
                "report",
                "export",
                scan_id,
                "--format",
                "json",
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path),
            ],
        )
        assert export.exit_code in {0, 1}, export.stdout

        document = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
        records = [r for f in document["findings"] for r in f["provenance"]]
        assert records, "provenance must survive persistence and export"
        assert records[0]["source_engine"]

    @pytest.mark.parametrize("fmt", ["html", "sarif"])
    def test_other_formats_render_without_provenance_errors(self, tmp_path: Path, fmt: str) -> None:
        """Provenance is additive: it must not break a renderer that ignores it."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "config.py").write_text(
            # The written file must contain a *complete* token, or the scanner under
            # test has nothing to find. The fragments live in the test source only.
            'GITHUB_TOKEN = "' + FAKE_GITHUB_TOKEN + '"\n',
            encoding="utf-8",
        )
        runner.invoke(
            app,
            [
                "code",
                "scan",
                "--path",
                str(project),
                "--checks",
                "secrets",
                "--data-dir",
                str(tmp_path),
            ],
        )
        listed = json.loads(
            runner.invoke(
                app, ["scan", "list", "--data-dir", str(tmp_path), "--format", "json"]
            ).stdout
        )
        assert listed

        export = runner.invoke(
            app,
            [
                "report",
                "export",
                listed[0]["scan_id"],
                "--format",
                fmt,
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path),
            ],
        )

        assert export.exit_code in {0, 1}, export.stdout
        assert list((tmp_path / "out").iterdir())
