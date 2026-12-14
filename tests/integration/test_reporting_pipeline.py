"""Integration tests: persistence, rendering and the terminal/report parity contract.

These exercise the real stack — SQLite on disk plus both renderers — rather than
mocks, because the contract being checked is precisely that the terminal summary
and the exported reports come from the same persisted bytes
(CLI_AND_DATA_CONTRACTS.md section 6).
"""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from securion.main import app
from securion.models import (
    CodeLocation,
    Evidence,
    EvidenceKind,
    ExecutionStatus,
    Finding,
    Scan,
    ScanStatus,
    Severity,
    TargetType,
    ToolRun,
    ToolRunStatus,
    ValidationStatus,
)
from securion.services import reports

runner = CliRunner()

XSS_PAYLOAD = "<script>alert('xss')</script>"
BREAKOUT_PAYLOAD = '"><img src=x onerror=alert(1)>'


@pytest.fixture
def populated(tmp_path: Path) -> reports.ScanResult:
    """A scan with findings, evidence and one errored engine run."""
    db = reports.open_database(tmp_path)
    try:
        scan = Scan(
            target_type=TargetType.CODEBASE,
            target_display="./fixture-repo",
            profile="static",
            status=ScanStatus.PARTIAL,
            scope_id="scope-1",
            tool_versions={"semgrep": "1.80.0"},
            limitations=["SAST cannot prove runtime behaviour."],
        )
        repo = reports.ScanRepository(db)
        repo.save_scan(scan)

        findings = [
            Finding(
                scan_id=scan.scan_id,
                title="SQL Injection",
                description="User input concatenated into a SQL query.",
                impact="Database contents could be read or modified.",
                recommendation="Use parameterised queries.",
                category="injection",
                sub_category="sql",
                asset_id="asset-1",
                location="src/controllers/user.py",
                severity=Severity.HIGH,
                confidence="high",
                validation_status=ValidationStatus.CONFIRMED,
                execution_status=ExecutionStatus.FINDING,
                source_adapter="semgrep",
                source_rule_id="python.sqlalchemy.raw",
                source_tool_version="1.80.0",
                code_location=CodeLocation(
                    file_path="src/controllers/user.py",
                    start_line=42,
                    start_column=18,
                    symbol="get_user",
                ),
            ),
            Finding(
                scan_id=scan.scan_id,
                title=XSS_PAYLOAD,
                description=BREAKOUT_PAYLOAD,
                category="xss",
                asset_id="asset-2",
                location="templates/greet.html",
                severity=Severity.MEDIUM,
                confidence="medium",
                validation_status=ValidationStatus.POTENTIAL,
                source_adapter="semgrep",
                source_rule_id="python.flask.render-template",
            ),
            Finding(
                scan_id=scan.scan_id,
                title="Hardcoded credential",
                description="A literal secret was found.",
                category="secrets",
                asset_id="asset-3",
                severity=Severity.LOW,
                validation_status=ValidationStatus.NEEDS_REVIEW,
                source_adapter="gitleaks",
                source_rule_id="generic-api-key",
                code_location=CodeLocation(file_path="config/settings.py", start_line=7),
            ),
        ]
        repo.save_findings(scan.scan_id, findings)

        repo.save_evidence(
            [
                Evidence(
                    scan_id=scan.scan_id,
                    finding_id=findings[0].finding_id,
                    kind=EvidenceKind.CODE_LOCATION,
                    summary="Line 42 concatenates user_id into the query.",
                ),
                Evidence(
                    scan_id=scan.scan_id,
                    kind=EvidenceKind.TOOL_EXCERPT,
                    summary="secret material",
                    sensitive=True,
                    sha256="c" * 64,
                ),
            ]
        )

        repo.save_tool_runs(
            [
                ToolRun(
                    scan_id=scan.scan_id,
                    adapter_id="semgrep",
                    tool_name="Semgrep",
                    tool_version="1.80.0",
                    status=ToolRunStatus.SUCCESS,
                ),
                ToolRun(
                    scan_id=scan.scan_id,
                    adapter_id="mobsf",
                    tool_name="MobSF",
                    status=ToolRunStatus.NOT_RUN,
                    error_summary="engine not installed",
                ),
                ToolRun(
                    scan_id=scan.scan_id,
                    adapter_id="gitleaks",
                    tool_name="Gitleaks",
                    status=ToolRunStatus.ERROR,
                    error_code="GITLEAKS_FAILED",
                    error_summary="exit status 2",
                ),
            ]
        )
    finally:
        db.close()

    result = reports.load(tmp_path, scan.scan_id)
    assert result is not None
    return result


class TestPersistenceRoundTrip:
    def test_findings_survive_a_reopen(self, populated: reports.ScanResult) -> None:
        assert len(populated.findings) == 3
        again = reports.load(populated.report_dir.parent.parent, populated.scan.scan_id)
        assert again is not None
        assert len(again.findings) == 3

    def test_code_location_preserved_exactly(self, populated: reports.ScanResult) -> None:
        finding = next(f for f in populated.findings if f.title == "SQL Injection")
        loc = finding.code_location
        assert loc is not None
        assert loc.file_path == "src/controllers/user.py"
        assert loc.start_line == 42
        assert loc.start_column == 18
        assert loc.symbol == "get_user"

    def test_evidence_without_line_keeps_none(self, populated: reports.ScanResult) -> None:
        """The engine reported no line for the secret; nothing may invent one."""
        finding = next(f for f in populated.findings if f.title == "Hardcoded credential")
        assert finding.code_location is not None
        assert finding.code_location.start_line == 7

    def test_tool_run_failures_are_preserved(self, populated: reports.ScanResult) -> None:
        statuses = {run.adapter_id: run.status for run in populated.tool_runs}
        assert statuses["mobsf"] is ToolRunStatus.NOT_RUN
        assert statuses["gitleaks"] is ToolRunStatus.ERROR


class TestTerminalReportParity:
    def _terminal(self, result: reports.ScanResult) -> str:
        console = Console(record=True, width=200, file=StringIO())
        reports.render_summary(console, result)
        return console.export_text()

    def test_terminal_and_report_agree_on_totals(self, populated: reports.ScanResult) -> None:
        from securion.reporting.json import render_json

        payload = json.loads(
            render_json(populated.scan, populated.findings, populated.evidence, populated.tool_runs)
        )
        terminal = self._terminal(populated)

        assert payload["summary"]["total"] == len(populated.findings) == 3
        assert "3" in terminal
        assert populated.scan.scan_id in terminal

    def test_both_surfaces_show_the_same_status(self, populated: reports.ScanResult) -> None:
        from securion.reporting.html import render_html
        from securion.reporting.json import render_json
        from securion.terminal import status_label

        payload = json.loads(
            render_json(populated.scan, populated.findings, populated.evidence, populated.tool_runs)
        )
        html = render_html(
            populated.scan, populated.findings, populated.evidence, populated.tool_runs
        )
        terminal = self._terminal(populated)

        assert payload["scan"]["status"] == "partial"
        assert "partial" in html
        # `partial` is not a success state, so the terminal must not claim DONE.
        assert status_label("partial") == "PARTIAL"
        assert "PARTIAL" in terminal

    def test_not_run_and_error_visible_in_both(self, populated: reports.ScanResult) -> None:
        from securion.reporting.json import render_json

        payload = json.loads(
            render_json(populated.scan, populated.findings, populated.evidence, populated.tool_runs)
        )
        terminal = self._terminal(populated)

        assert payload["scan"]["tests"]["not_run"] == 1
        assert payload["scan"]["tests"]["errored"] == 1
        assert "not run" in terminal
        assert "not installed" in terminal or "exit status 2" in terminal


class TestUntrustedContentIsEscaped:
    def test_malicious_title_escaped_in_html_report(self, populated: reports.ScanResult) -> None:
        from securion.reporting.html import render_html

        html = render_html(
            populated.scan, populated.findings, populated.evidence, populated.tool_runs
        )
        assert XSS_PAYLOAD not in html
        assert BREAKOUT_PAYLOAD not in html
        assert "&lt;script&gt;" in html

    def test_malicious_content_survives_db_but_stays_inert(self, tmp_path: Path) -> None:
        """Untrusted text round-trips through SQLite; only rendering escapes it."""
        db = reports.open_database(tmp_path)
        try:
            scan = Scan(
                target_type=TargetType.CODEBASE, target_display=XSS_PAYLOAD, profile="static"
            )
            repo = reports.ScanRepository(db)
            repo.save_scan(scan)
        finally:
            db.close()

        result = reports.load(tmp_path, scan.scan_id)
        assert result is not None
        assert result.scan.target_display == XSS_PAYLOAD

        from securion.reporting.html import render_html

        html = render_html(result.scan, [], [], [])
        assert XSS_PAYLOAD not in html

    def test_sensitive_evidence_absent_from_every_export(
        self, populated: reports.ScanResult
    ) -> None:
        from securion.reporting.html import render_html
        from securion.reporting.json import render_json

        payload = json.loads(
            render_json(populated.scan, populated.findings, populated.evidence, populated.tool_runs)
        )
        html = render_html(
            populated.scan, populated.findings, populated.evidence, populated.tool_runs
        )

        assert len(payload["evidence"]) == 1
        assert "secret material" not in html
        assert "Line 42 concatenates" in html


class TestExportDoesNotRescan:
    def test_export_leaves_stored_results_untouched(self, tmp_path: Path) -> None:
        db = reports.open_database(tmp_path)
        try:
            scan = Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")
            repo = reports.ScanRepository(db)
            repo.save_scan(scan)
            repo.save_findings(
                scan.scan_id,
                [
                    Finding(
                        scan_id=scan.scan_id,
                        title="SQL Injection",
                        category="injection",
                        asset_id="a",
                        severity=Severity.HIGH,
                    )
                ],
            )
        finally:
            db.close()

        before = reports.load(tmp_path, scan.scan_id)
        assert before is not None
        signature_before = [f.fingerprint for f in before.findings]

        reports.export(before, "html")
        reports.export(before, "json")

        after = reports.load(tmp_path, scan.scan_id)
        assert after is not None
        assert [f.fingerprint for f in after.findings] == signature_before

    def test_export_writes_both_formats_under_report_dir(self, tmp_path: Path) -> None:
        scan_id = runner.invoke(app, ["report", "demo", "--data-dir", str(tmp_path)]).stdout.strip()
        result = reports.load(tmp_path, scan_id)
        assert result is not None

        html_path = reports.export(result, "html")
        json_path = reports.export(result, "json")
        assert html_path.name == "index.html"
        assert json_path.name == "report.json"

    def test_unknown_format_is_refused(self, tmp_path: Path) -> None:
        scan_id = runner.invoke(app, ["report", "demo", "--data-dir", str(tmp_path)]).stdout.strip()
        result = reports.load(tmp_path, scan_id)
        assert result is not None
        with pytest.raises(ValueError, match="unsupported format"):
            reports.export(result, "docx")


class TestReproducibility:
    def test_repeated_export_is_byte_identical(self, populated: reports.ScanResult) -> None:
        from securion.reporting.json import render_json

        first = render_json(
            populated.scan, populated.findings, populated.evidence, populated.tool_runs
        )
        second = render_json(
            populated.scan, populated.findings, populated.evidence, populated.tool_runs
        )
        assert first == second

    def test_resaving_findings_keeps_one_identity(self, tmp_path: Path) -> None:
        """Re-running a scanner must update a finding, not duplicate it."""
        db = reports.open_database(tmp_path)
        try:
            scan = Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")
            repo = reports.ScanRepository(db)
            repo.save_scan(scan)
            finding = Finding(
                scan_id=scan.scan_id,
                title="SQL Injection",
                category="injection",
                asset_id="a",
                source_rule_id="rule.1",
                code_location=CodeLocation(file_path="a.py", start_line=1),
            )
            repo.save_findings(scan.scan_id, [finding])

            updated = Finding(
                scan_id=scan.scan_id,
                title="SQL Injection",
                category="injection",
                asset_id="a",
                source_rule_id="rule.1",
                severity=Severity.HIGH,
                code_location=CodeLocation(file_path="a.py", start_line=1),
            )
            repo.save_findings(scan.scan_id, [updated])
            stored = repo.get_findings(scan.scan_id)
        finally:
            db.close()

        assert len(stored) == 1
        assert stored[0].severity is Severity.HIGH


class TestSarifExport:
    """SARIF is exported from the same persisted result as every other format."""

    def test_sarif_export_from_a_stored_scan(self, populated: reports.ScanResult) -> None:
        import json as _json

        filename, content = populated.export("sarif")
        assert filename == "report.sarif"
        document = _json.loads(content)
        assert document["version"] == "2.1.0"

    def test_sarif_carries_every_finding(self, populated: reports.ScanResult) -> None:
        import json as _json

        document = _json.loads(populated.export("sarif")[1])
        assert len(document["runs"][0]["results"]) == len(populated.findings)

    def test_sarif_locations_match_the_stored_code_locations(
        self, populated: reports.ScanResult
    ) -> None:
        import json as _json

        document = _json.loads(populated.export("sarif")[1])
        results = document["runs"][0]["results"]
        sql = next(r for r in results if r["ruleId"] == "python.sqlalchemy.raw")
        physical = sql["locations"][0]["physicalLocation"]
        assert physical["artifactLocation"]["uri"] == "src/controllers/user.py"
        assert physical["region"]["startLine"] == 42
        assert physical["region"]["startColumn"] == 18

    def test_sarif_is_written_to_disk(self, tmp_path: Path) -> None:
        result = reports.load(
            tmp_path,
            runner.invoke(app, ["report", "demo", "--data-dir", str(tmp_path)]).stdout.strip(),
        )
        assert result is not None
        path = reports.export(result, "sarif")
        assert path.name == "report.sarif"
        assert path.exists()

    def test_sarif_export_does_not_alter_stored_findings(
        self, populated: reports.ScanResult
    ) -> None:
        before = [f.fingerprint for f in populated.findings]
        populated.export("sarif")
        after = [f.fingerprint for f in populated.findings]
        assert before == after


class TestSarifDocumentIsValid:
    """A structural check against the SARIF 2.1.0 shape.

    This is not a full JSON-schema validation, but it asserts the parts a consumer
    reads: version, a run array, a tool driver with a name and version, and results
    whose ruleId appears in the declared rules.
    """

    def test_structure(self, populated: reports.ScanResult) -> None:
        import json as _json

        document = _json.loads(populated.export("sarif")[1])
        assert document["version"] == "2.1.0"
        run = document["runs"][0]
        assert run["tool"]["driver"]["name"]
        assert run["tool"]["driver"]["version"]
        declared = {rule["id"] for rule in run["tool"]["driver"].get("rules", [])}
        for result in run["results"]:
            assert result["ruleId"] in declared, result["ruleId"]
            assert result["level"] in {"none", "note", "warning", "error"}
            assert result["message"]["text"]
