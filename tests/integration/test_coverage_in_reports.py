"""The coverage table appears in every report, from the same persisted scan.

V2 §7: "Reports must include a coverage table showing check ID, category, status,
engine, reason if not run, and evidence reference." The JSON and HTML reports are both
rendered from `ScanResult`, so the table is added in the shared report document and the
HTML reads from that — never computed twice, never disagreeing.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from securion.main import app

runner = CliRunner()

FAKE_TOKEN = "ghp_" + "0" * 36


def bounded_scan(tmp_path: Path) -> dict:
    project = tmp_path / "project"
    project.mkdir()
    (project / "config.py").write_text(f'GITHUB_TOKEN = "{FAKE_TOKEN}"\n', encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "code",
            "scan",
            "--path",
            str(project),
            "--checks",
            "secrets",
            "--data-dir",
            str(tmp_path / "data"),
            "--format",
            "json",
        ],
    )
    assert result.exit_code in {0, 1}, result.stdout
    return json.loads(result.stdout)


class TestCoverageInJsonReport:
    def test_a_coverage_table_is_present(self, tmp_path: Path) -> None:
        payload = bounded_scan(tmp_path)

        assert "coverage" in payload

    def test_every_check_has_the_required_columns(self, tmp_path: Path) -> None:
        payload = bounded_scan(tmp_path)
        row = payload["coverage"]["checks"][0]

        assert set(row) == {"check_id", "category", "status", "engine", "findings", "reason"}

    def test_a_check_that_ran_is_a_finding_or_a_pass(self, tmp_path: Path) -> None:
        payload = bounded_scan(tmp_path)
        statuses = {row["status"] for row in payload["coverage"]["checks"]}

        assert statuses <= {"PASS", "FINDING"}
        assert "FINDING" in statuses

    def test_the_summary_says_the_scan_is_complete(self, tmp_path: Path) -> None:
        payload = bounded_scan(tmp_path)

        assert payload["coverage"]["summary"]["complete"] is True

    def test_no_check_is_silently_absent(self, tmp_path: Path) -> None:
        """Every recorded tool run must have a row."""
        payload = bounded_scan(tmp_path)

        run_ids = {run["adapter_id"] for run in payload["tool_runs"]}
        row_ids = {row["check_id"] for row in payload["coverage"]["checks"]}
        assert run_ids == row_ids


class TestCoverageInHtmlReport:
    def test_html_contains_the_coverage_section(self, tmp_path: Path) -> None:
        bounded_scan(tmp_path)
        listed = json.loads(
            runner.invoke(
                app,
                [
                    "scan",
                    "list",
                    "--data-dir",
                    str(tmp_path / "data"),
                    "--format",
                    "json",
                ],
            ).stdout
        )
        export = runner.invoke(
            app,
            [
                "report",
                "export",
                listed[0]["scan_id"],
                "--format",
                "html",
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path / "data"),
            ],
        )
        assert export.exit_code in {0, 1}, export.stdout

        document = (tmp_path / "out" / "index.html").read_text(encoding="utf-8")
        assert "Coverage" in document
        assert "securion-secrets" in document

    def test_an_incomplete_scan_says_so(self, tmp_path: Path) -> None:
        """Run no engine at all: the coverage table must show NOT_RUN, not a clean pass."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "app.py").write_text("x = 1\n", encoding="utf-8")
        runner.invoke(
            app,
            [
                "code",
                "scan",
                "--path",
                str(project),
                "--adapters",
                "pip-audit",
                "--data-dir",
                str(tmp_path / "data"),
            ],
        )
        listed = json.loads(
            runner.invoke(
                app,
                ["scan", "list", "--data-dir", str(tmp_path / "data"), "--format", "json"],
            ).stdout
        )
        export = runner.invoke(
            app,
            [
                "report",
                "export",
                listed[0]["scan_id"],
                "--format",
                "json",
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path / "data"),
            ],
        )
        assert export.exit_code in {0, 1}, export.stdout

        report = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
        coverage = report["coverage"]
        assert coverage["summary"]["complete"] is False
        assert coverage["checks"][0]["status"] == "NOT_RUN"
        assert coverage["checks"][0]["reason"]
