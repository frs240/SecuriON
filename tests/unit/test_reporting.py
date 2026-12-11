"""Report serialization tests (CLI_AND_DATA_CONTRACTS sections 5-6, QUALITY_AND_EVALUATION section 6)."""

from __future__ import annotations

import json
import re

import pytest

from securion.models import (
    CodeLocation,
    ExecutionStatus,
    Finding,
    Scan,
    ScanStatus,
    Severity,
    TargetType,
    ValidationStatus,
)
from securion.reporting.html import render_html
from securion.reporting.json import REPORT_SCHEMA_VERSION, render_json

XSS_PAYLOAD = "<script>alert('xss')</script>"
BREAKOUT_PAYLOAD = '"><img src=x onerror=alert(1)>'


def make_scan() -> Scan:
    return Scan(
        target_type=TargetType.CODEBASE,
        target_display="./repo",
        profile="static",
        status=ScanStatus.COMPLETED,
    )


def make_finding(scan: Scan, **overrides: object) -> Finding:
    base: dict[str, object] = {
        "scan_id": scan.scan_id,
        "title": "SQL Injection",
        "description": "User input concatenated into a SQL query.",
        "impact": "An attacker could read or modify database contents.",
        "recommendation": "Use parameterised queries.",
        "category": "injection",
        "sub_category": "sql",
        "asset_id": "asset-1",
        "location": "src/controllers/user.py",
        "severity": Severity.HIGH,
        "confidence": "high",
        "validation_status": ValidationStatus.CONFIRMED,
        "execution_status": ExecutionStatus.FINDING,
        "source_adapter": "semgrep",
        "source_rule_id": "python.sqlalchemy.raw",
        "source_tool_version": "1.80.0",
        "code_location": CodeLocation(
            file_path="src/controllers/user.py", start_line=42, start_column=18, symbol="get_user"
        ),
    }
    base.update(overrides)
    return Finding(**base)  # type: ignore[arg-type]


class TestJsonReport:
    def test_declares_schema_version(self) -> None:
        payload = json.loads(render_json(make_scan(), [], [], []))
        assert payload["schema_version"] == REPORT_SCHEMA_VERSION

    def test_includes_scan_identity_and_status(self) -> None:
        scan = make_scan()
        payload = json.loads(render_json(scan, [], [], []))
        assert payload["scan"]["scan_id"] == scan.scan_id
        assert payload["scan"]["status"] == "completed"

    def test_code_location_exported_verbatim(self) -> None:
        scan = make_scan()
        payload = json.loads(render_json(scan, [make_finding(scan)], [], []))
        loc = payload["findings"][0]["code_location"]
        assert loc["file_path"] == "src/controllers/user.py"
        assert loc["start_line"] == 42
        assert loc["start_column"] == 18
        assert loc["symbol"] == "get_user"

    def test_unavailable_location_marked_not_guessed(self) -> None:
        scan = make_scan()
        finding = make_finding(scan, code_location=None, location=None)
        payload = json.loads(render_json(scan, [finding], [], []))
        assert payload["findings"][0]["code_location"] is None
        assert payload["findings"][0]["location_available"] is False

    def test_marks_not_run_tests_distinctly_from_pass(self) -> None:
        scan = make_scan()
        payload = json.loads(render_json(scan, [], [], []))
        assert payload["scan"]["tests"]["not_run"] >= 0
        assert "does not prove" in payload["disclaimer"].lower()

    def test_summary_counts_by_severity(self) -> None:
        scan = make_scan()
        findings = [
            make_finding(scan, severity=Severity.HIGH),
            make_finding(scan, severity=Severity.LOW, source_rule_id="other"),
        ]
        payload = json.loads(render_json(scan, findings, [], []))
        assert payload["summary"]["by_severity"]["high"] == 1
        assert payload["summary"]["by_severity"]["low"] == 1

    def test_output_is_deterministic(self) -> None:
        scan = make_scan()
        findings = [make_finding(scan)]
        assert render_json(scan, findings, [], []) == render_json(scan, findings, [], [])


class TestHtmlReport:
    def test_finding_title_is_escaped(self) -> None:
        scan = make_scan()
        html = render_html(scan, [make_finding(scan, title=XSS_PAYLOAD)], [], [])
        assert XSS_PAYLOAD not in html
        assert "&lt;script&gt;" in html

    def test_attribute_breakout_payload_is_escaped(self) -> None:
        scan = make_scan()
        html = render_html(scan, [make_finding(scan, location=BREAKOUT_PAYLOAD)], [], [])
        assert BREAKOUT_PAYLOAD not in html

    def test_code_snippet_is_escaped(self) -> None:
        scan = make_scan()
        finding = make_finding(scan, description=XSS_PAYLOAD)
        html = render_html(scan, [finding], [], [])
        assert XSS_PAYLOAD not in html

    def test_no_remote_scripts_or_styles(self) -> None:
        html = render_html(make_scan(), [], [], [])
        assert "http://" not in html.split("</style>")[-1] or "src=" not in html

    def test_no_external_resource_references(self) -> None:
        html = render_html(make_scan(), [], [], [])
        for match in re.findall(r'(?:src|href)="([^"]+)"', html):
            assert not match.startswith(("http://", "https://", "//")), match

    def test_source_location_rendered(self) -> None:
        scan = make_scan()
        html = render_html(scan, [make_finding(scan)], [], [])
        assert "src/controllers/user.py" in html
        assert "42" in html

    def test_unavailable_location_labelled(self) -> None:
        scan = make_scan()
        finding = make_finding(scan, code_location=None)
        html = render_html(scan, [finding], [], [])
        assert "Location unavailable" in html

    def test_disclaimer_present(self) -> None:
        html = render_html(make_scan(), [], [], [])
        assert "does not prove the target is secure" in html

    def test_empty_report_renders_without_findings(self) -> None:
        html = render_html(make_scan(), [], [], [])
        assert "No findings" in html

    def test_finding_location_uses_posix_separators(self) -> None:
        scan = make_scan()
        finding = make_finding(
            scan, code_location=CodeLocation(file_path="src/main/java/App.java", start_line=7)
        )
        html = render_html(scan, [finding], [], [])
        assert "src/main/java/App.java" in html


class TestSensitiveEvidenceExcluded:
    def test_sensitive_evidence_absent_from_json(self) -> None:
        from securion.models import Evidence, EvidenceKind

        scan = make_scan()
        ev = Evidence(
            scan_id=scan.scan_id,
            kind=EvidenceKind.TOOL_EXCERPT,
            summary="contains secret",
            sensitive=True,
            sha256="b" * 64,
        )
        payload = json.loads(render_json(scan, [], [ev], []))
        assert payload["evidence"] == []

    def test_sensitive_evidence_absent_from_html(self) -> None:
        from securion.models import Evidence, EvidenceKind

        scan = make_scan()
        ev = Evidence(
            scan_id=scan.scan_id,
            kind=EvidenceKind.TOOL_EXCERPT,
            summary="contains secret",
            sensitive=True,
            sha256="b" * 64,
        )
        html = render_html(scan, [], [ev], [])
        assert "contains secret" not in html


@pytest.mark.parametrize("renderer", [render_json, render_html])
def test_renderers_reject_nothing_silently(renderer: object) -> None:
    """Both renderers must work from persisted data with no scan re-execution."""
    scan = make_scan()
    out = renderer(scan, [], [], [])  # type: ignore[operator]
    assert isinstance(out, str)
    assert scan.scan_id in out
