"""SARIF export tests (IMPLEMENTATION_PLAN Phase 6, CLI_AND_DATA_CONTRACTS section 6).

SARIF is what CI systems and GitHub code scanning read. The properties that matter
are: a valid 2.1.0 document, every finding present, rule ids preserved so a result can
be traced to the engine, and physical locations carried through with the file path
relative to the scan root and one-based line/column — never invented when the engine
did not supply them.
"""

from __future__ import annotations

import json

import pytest

from securion.models import (
    CodeLocation,
    ExecutionStatus,
    Finding,
    Scan,
    Severity,
    TargetType,
    ValidationStatus,
)
from securion.reporting.sarif import SARIF_VERSION, render_sarif

TOOL_NAME = "SecuriON"


def make_scan() -> Scan:
    return Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")


def make_finding(scan: Scan, **overrides: object) -> Finding:
    base: dict[str, object] = {
        "scan_id": scan.scan_id,
        "title": "SQL Injection",
        "description": "User input concatenated into a SQL query.",
        "recommendation": "Use parameterised queries.",
        "category": "injection",
        "asset_id": "src/controllers/user.py",
        "location": "src/controllers/user.py",
        "severity": Severity.HIGH,
        "validation_status": ValidationStatus.CONFIRMED,
        "execution_status": ExecutionStatus.FINDING,
        "source_adapter": "semgrep",
        "source_rule_id": "securion.python.sql-injection.string-concat",
        "source_tool_version": "1.189.0",
        "code_location": CodeLocation(
            file_path="src/controllers/user.py", start_line=42, start_column=18, symbol="get_user"
        ),
    }
    base.update(overrides)
    return Finding(**base)  # type: ignore[arg-type]


def load(payload: str) -> dict:
    return json.loads(payload)


class TestDocumentShape:
    def test_declares_sarif_2_1_0(self) -> None:
        document = load(render_sarif(make_scan(), [], []))
        assert document["version"] == SARIF_VERSION == "2.1.0"
        assert document["$schema"].endswith("sarif-schema-2.1.0.json")

    def test_has_a_single_run(self) -> None:
        document = load(render_sarif(make_scan(), [], []))
        assert len(document["runs"]) == 1

    def test_run_names_the_tool(self) -> None:
        run = load(render_sarif(make_scan(), [], []))["runs"][0]
        assert run["tool"]["driver"]["name"] == TOOL_NAME
        assert run["tool"]["driver"]["version"]

    def test_empty_scan_yields_no_results(self) -> None:
        run = load(render_sarif(make_scan(), [], []))["runs"][0]
        assert run["results"] == []


class TestResults:
    def test_one_result_per_finding(self) -> None:
        scan = make_scan()
        findings = [make_finding(scan), make_finding(scan, source_rule_id="other.rule")]
        run = load(render_sarif(scan, findings, []))["runs"][0]
        assert len(run["results"]) == 2

    def test_rule_id_is_preserved(self) -> None:
        scan = make_scan()
        run = load(render_sarif(scan, [make_finding(scan)], []))["runs"][0]
        assert run["results"][0]["ruleId"] == "securion.python.sql-injection.string-concat"

    def test_each_rule_is_declared_once(self) -> None:
        scan = make_scan()
        findings = [
            make_finding(scan),
            make_finding(scan, code_location=CodeLocation(file_path="src/other.py", start_line=7)),
        ]
        driver = load(render_sarif(scan, findings, []))["runs"][0]["tool"]["driver"]
        rule_ids = [rule["id"] for rule in driver["rules"]]
        assert rule_ids.count("securion.python.sql-injection.string-concat") == 1

    def test_severity_maps_to_sarif_level(self) -> None:
        scan = make_scan()
        cases = {
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFORMATIONAL: "note",
            Severity.UNKNOWN: "none",
        }
        for severity, expected in cases.items():
            run = load(render_sarif(scan, [make_finding(scan, severity=severity)], []))["runs"][0]
            assert run["results"][0]["level"] == expected, severity

    def test_message_uses_the_title(self) -> None:
        scan = make_scan()
        run = load(render_sarif(scan, [make_finding(scan)], []))["runs"][0]
        assert run["results"][0]["message"]["text"] == "SQL Injection"

    def test_result_carries_the_engine_as_a_property(self) -> None:
        """A result must be traceable to the adapter that produced it."""
        scan = make_scan()
        run = load(render_sarif(scan, [make_finding(scan)], []))["runs"][0]
        props = run["results"][0]["properties"]
        assert props["source_adapter"] == "semgrep"
        assert props["source_tool_version"] == "1.189.0"


class TestPhysicalLocations:
    def _location(self, finding: Finding) -> dict:
        scan = make_scan()
        run = load(render_sarif(scan, [finding], []))["runs"][0]
        return run["results"][0]["locations"][0]["physicalLocation"]

    def test_file_path_is_relative_and_posix(
        self,
    ) -> None:
        location = self._location(make_finding(make_scan()))
        uri = location["artifactLocation"]["uri"]
        assert uri == "src/controllers/user.py"
        assert "\\" not in uri

    def test_start_line_and_column_are_one_based(self) -> None:
        location = self._location(make_finding(make_scan()))
        region = location["region"]
        assert region["startLine"] == 42
        assert region["startColumn"] == 18
        # endLine is omitted when it equals startLine: SARIF defaults it to
        # startLine, so repeating it adds nothing.
        assert "endLine" not in region

    def test_multi_line_region_carries_end_line(self) -> None:
        finding = make_finding(
            make_scan(),
            code_location=CodeLocation(file_path="a.py", start_line=10, end_line=14),
        )
        region = self._location(finding)["region"]
        assert region["startLine"] == 10
        assert region["endLine"] == 14

    def test_symbol_becomes_a_logical_location(self) -> None:
        scan = make_scan()
        run = load(render_sarif(scan, [make_finding(scan)], []))["runs"][0]
        logical = run["results"][0]["locations"][0].get("logicalLocations")
        assert logical and logical[0]["name"] == "get_user"

    def test_missing_line_does_not_invent_a_region(self) -> None:
        """A finding without a line must not carry a fabricated region."""
        finding = make_finding(make_scan(), code_location=CodeLocation(file_path="src/config.py"))
        location = self._location(finding)
        assert location["artifactLocation"]["uri"] == "src/config.py"
        assert "region" not in location

    def test_finding_without_location_is_still_reported(self) -> None:
        """A dependency finding has no file; it must appear, just without a location."""
        scan = make_scan()
        finding = make_finding(
            scan, code_location=None, location=None, asset_id="django==2.2", category="dependency"
        )
        run = load(render_sarif(scan, [finding], []))["runs"][0]
        assert len(run["results"]) == 1
        assert run["results"][0].get("locations", []) == []

    def test_missing_column_omits_only_the_column(self) -> None:
        finding = make_finding(
            make_scan(), code_location=CodeLocation(file_path="a.py", start_line=5)
        )
        region = self._location(finding)["region"]
        assert region["startLine"] == 5
        assert "startColumn" not in region


class TestDocumentValidity:
    def test_serializes_without_raising(self) -> None:
        scan = make_scan()
        payload = render_sarif(scan, [make_finding(scan)], [])
        assert json.loads(payload)

    def test_malicious_title_stays_inert_data(self) -> None:
        """SARIF is JSON, and its consumer is a parser, not a browser.

        The title is preserved verbatim as a data value: escaping it into entities
        would corrupt the finding's text. What matters is that the document stays
        valid JSON, which the round-trip below proves.
        """
        scan = make_scan()
        finding = make_finding(scan, title='<script>alert("x")</script>')
        payload = render_sarif(scan, [finding], [])
        document = json.loads(payload)
        assert document["runs"][0]["results"][0]["message"]["text"] == '<script>alert("x")</script>'

    def test_output_is_deterministic(self) -> None:
        scan = make_scan()
        findings = [make_finding(scan)]
        assert render_sarif(scan, findings, []) == render_sarif(scan, findings, [])

    def test_results_are_ordered_stably(self) -> None:
        """Order must not depend on dict iteration; CI diffs would churn otherwise."""
        scan = make_scan()
        findings = [
            make_finding(scan, title="b", source_rule_id="rule.b"),
            make_finding(scan, title="a", source_rule_id="rule.a"),
        ]
        first = load(render_sarif(scan, findings, []))["runs"][0]["results"]
        second = load(render_sarif(scan, list(reversed(findings)), []))["runs"][0]["results"]
        assert [r["ruleId"] for r in first] == [r["ruleId"] for r in second]


class TestErrorHandling:
    def test_non_finding_input_raises(self) -> None:
        with pytest.raises((TypeError, AttributeError)):
            render_sarif(make_scan(), [{"not": "a finding"}], [])  # type: ignore[list-item]
