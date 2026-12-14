"""The coverage table appears in every report, from the same persisted scan.

V2 §7: "Reports must include a coverage table showing check ID, category, status,
engine, reason if not run, and evidence reference." The JSON and HTML reports are both
rendered from `ScanResult`, so the table is added in the shared report document and the
HTML reads from that — never computed twice, never disagreeing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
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


class TestCorrelationInReports:
    def test_a_scan_with_one_engine_has_no_groups(self, tmp_path: Path) -> None:
        """Correlation needs two engines; one engine cannot corroborate itself."""
        payload = bounded_scan(tmp_path)

        assert payload["correlations"] == []

    def test_the_report_always_carries_the_correlation_key(self, tmp_path: Path) -> None:
        payload = bounded_scan(tmp_path)

        assert "correlations" in payload

    def test_two_engines_on_the_same_line_produce_a_group(self, tmp_path: Path) -> None:
        """Built from persisted findings rather than a scanner run, so the group is
        provable without two external engines."""
        from securion.models import (
            CodeLocation,
            Finding,
            Scan,
            ScanStatus,
            TargetType,
            ToolRun,
            ToolRunStatus,
        )
        from securion.reporting.json import build_report

        scan = Scan(
            target_type=TargetType.CODEBASE,
            target_display="./repo",
            profile="static",
            status=ScanStatus.COMPLETED,
        )
        findings = [
            Finding(
                title="SQL injection",
                category="injection",
                asset_id="app.py",
                source_adapter="semgrep",
                source_rule_id="sec.a",
                code_location=CodeLocation(file_path="app.py", start_line=10),
            ),
            Finding(
                title="Possible SQL injection",
                category="injection",
                asset_id="app.py",
                source_adapter="zap",
                source_rule_id="zap.1",
                code_location=CodeLocation(file_path="app.py", start_line=10),
            ),
        ]
        runs = [
            ToolRun(scan_id=scan.scan_id, adapter_id=e, tool_name=e, status=ToolRunStatus.SUCCESS)
            for e in ("semgrep", "zap")
        ]

        document = build_report(scan, findings, [], runs)

        assert len(document["correlations"]) == 1
        group = document["correlations"][0]
        assert group["engines"] == ["semgrep", "zap"]
        assert group["severity"] == "unknown"  # both findings default to unknown
        assert set(group["rule_ids"]) == {"sec.a", "zap.1"}


class TestPdfExport:
    def test_exporting_pdf_writes_a_pdf(self, tmp_path: Path) -> None:
        from securion.reporting.pdf import pdf_available

        if not pdf_available():
            pytest.skip("the pdf extra is not installed")
        bounded_scan(tmp_path)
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
                "pdf",
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path / "data"),
            ],
        )

        assert export.exit_code in {0, 1}, export.stdout
        written = tmp_path / "out" / "report.pdf"
        assert written.read_bytes().startswith(b"%PDF-")

    def test_pdf_export_never_reruns_the_scan(self, tmp_path: Path) -> None:
        from securion.reporting.pdf import pdf_available

        if not pdf_available():
            pytest.skip("the pdf extra is not installed")
        bounded_scan(tmp_path)
        listed = json.loads(
            runner.invoke(
                app,
                ["scan", "list", "--data-dir", str(tmp_path / "data"), "--format", "json"],
            ).stdout
        )
        before = len(listed)

        runner.invoke(
            app,
            [
                "report",
                "export",
                listed[0]["scan_id"],
                "--format",
                "pdf",
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path / "data"),
            ],
        )

        after = json.loads(
            runner.invoke(
                app,
                ["scan", "list", "--data-dir", str(tmp_path / "data"), "--format", "json"],
            ).stdout
        )
        assert len(after) == before

    def test_pdf_without_the_extra_exits_three_with_instructions(
        self, tmp_path, monkeypatch
    ) -> None:
        """A missing optional dependency is exit 3 and a one-line fix, not a traceback."""
        import securion.reporting.pdf as pdf_module

        bounded_scan(tmp_path)
        listed = json.loads(
            runner.invoke(
                app,
                ["scan", "list", "--data-dir", str(tmp_path / "data"), "--format", "json"],
            ).stdout
        )
        monkeypatch.setattr(pdf_module, "_load_fpdf", lambda: None)

        export = runner.invoke(
            app,
            [
                "report",
                "export",
                listed[0]["scan_id"],
                "--format",
                "pdf",
                "--out",
                str(tmp_path / "out"),
                "--data-dir",
                str(tmp_path / "data"),
            ],
        )

        assert export.exit_code == 3, export.stdout
        assert "pdf" in export.stdout.lower()
        assert "pip install" in export.stdout.lower()
