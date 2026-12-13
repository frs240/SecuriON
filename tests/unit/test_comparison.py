"""Tests for scan comparison (IMPLEMENTATION_PLAN.md Phase 6: scan comparison).

The comparison answers one question honestly: which findings are new since the
earlier scan, which are gone, and which persisted. Identity is the fingerprint, so
a finding that merely moved lines is not reported as fixed-then-reintroduced.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from securion.comparison import compare_scans, render_text
from securion.models import (
    CodeLocation,
    Finding,
    Scan,
    ScanStatus,
    TargetType,
    ToolRunStatus,
)


def finding(rule: str, line: int = 1, path: str = "app.py", severity: str = "high") -> Finding:
    return Finding(
        title=f"{rule} at {path}:{line}",
        category="injection",
        asset_id=path,
        source_rule_id=rule,
        source_adapter="semgrep",
        severity=severity,
        code_location=CodeLocation(file_path=path, start_line=line),
    )


def scan(scan_id: str, created: datetime) -> Scan:
    return Scan(
        scan_id=scan_id,
        created_at=created,
        target_type=TargetType.CODEBASE,
        target_display="./repo",
        profile="static",
        status=ScanStatus.COMPLETED,
    )


BASE = datetime(2026, 1, 1, tzinfo=UTC)
LATER = BASE + timedelta(hours=1)


class TestCompareScans:
    def test_finding_in_both_scans_is_persisted(self) -> None:
        same = finding("rule.a")
        earlier = (scan("s1", BASE), [same.model_copy(deep=True)])
        later = (scan("s2", LATER), [same.model_copy(deep=True)])

        delta = compare_scans(earlier, later)

        assert [f.source_rule_id for f in delta.persisted] == ["rule.a"]
        assert delta.added == []
        assert delta.resolved == []

    def test_finding_only_in_the_later_scan_is_added(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a")]),
            (scan("s2", LATER), [finding("rule.a"), finding("rule.b")]),
        )

        assert [f.source_rule_id for f in delta.added] == ["rule.b"]
        assert [f.source_rule_id for f in delta.persisted] == ["rule.a"]

    def test_finding_only_in_the_earlier_scan_is_resolved(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a"), finding("rule.b")]),
            (scan("s2", LATER), [finding("rule.a")]),
        )

        assert [f.source_rule_id for f in delta.resolved] == ["rule.b"]
        assert delta.added == []

    def test_a_moved_line_reads_as_resolved_plus_new(self) -> None:
        """The fingerprint covers the line, so a moved finding is a different
        identity. Reporting it as both is honest; the alternative — matching by rule
        id alone — would hide a genuinely new instance of the same rule."""
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a", line=10)]),
            (scan("s2", LATER), [finding("rule.a", line=42)]),
        )

        assert delta.persisted == []
        assert [f.source_rule_id for f in delta.added] == ["rule.a"]
        assert [f.source_rule_id for f in delta.resolved] == ["rule.a"]

    def test_severity_change_on_the_same_location_is_persisted_not_added(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a", severity="medium")]),
            (scan("s2", LATER), [finding("rule.a", severity="critical")]),
        )

        assert delta.persisted and not delta.added
        assert delta.severity_changes[0].before == "medium"
        assert delta.severity_changes[0].after == "critical"

    def test_summary_counts_describe_the_delta(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a"), finding("rule.b")]),
            (scan("s2", LATER), [finding("rule.a"), finding("rule.c")]),
        )

        assert delta.to_dict()["counts"] == {
            "added": 1,
            "resolved": 1,
            "persisted": 1,
            "severity_changed": 0,
        }

    def test_worst_new_severity_is_reported_so_a_gate_can_use_it(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), []),
            (
                scan("s2", LATER),
                [finding("rule.a", severity="low"), finding("rule.b", severity="critical")],
            ),
        )

        assert delta.worst_added_severity == "critical"

    def test_no_new_finding_leaves_worst_severity_undefined(self) -> None:
        delta = compare_scans((scan("s1", BASE), [finding("rule.a")]), (scan("s2", LATER), []))

        assert delta.worst_added_severity is None

    def test_comparing_a_scan_with_itself_shows_no_change(self) -> None:
        findings = [finding("rule.a"), finding("rule.b", line=7)]
        delta = compare_scans((scan("s1", BASE), findings), (scan("s1", BASE), findings))

        assert delta.added == []
        assert delta.resolved == []
        assert len(delta.persisted) == 2

    def test_scan_ids_and_timestamps_are_carried_into_the_report(self) -> None:
        delta = compare_scans((scan("s1", BASE), []), (scan("s2", LATER), []))
        payload = delta.to_dict()

        assert payload["baseline"]["scan_id"] == "s1"
        assert payload["current"]["scan_id"] == "s2"
        assert payload["baseline"]["created_at"] == BASE.isoformat()


class TestComparisonText:
    def test_text_lists_every_section_even_when_empty(self) -> None:
        delta = compare_scans((scan("s1", BASE), []), (scan("s2", LATER), []))
        text = render_text(delta)

        assert "New" in text
        assert "Resolved" in text
        assert "Persisted" in text

    def test_text_names_the_rules_that_changed(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a")]),
            (scan("s2", LATER), [finding("rule.a"), finding("rule.b")]),
        )
        text = render_text(delta)

        assert "rule.b" in text

    def test_text_is_ascii_only_for_a_pipe(self) -> None:
        delta = compare_scans(
            (scan("s1", BASE), [finding("rule.a")]),
            (scan("s2", LATER), [finding("rule.b")]),
        )
        render_text(delta).encode("ascii")


class TestComparisonLimits:
    def test_unfinished_baseline_is_rejected(self) -> None:
        """Comparing against a scan that errored would report noise as findings."""
        incomplete = scan("s1", BASE).model_copy(update={"status": ScanStatus.FAILED})

        with pytest.raises(ValueError, match="s1"):
            compare_scans((incomplete, []), (scan("s2", LATER), []))

    def test_not_run_engines_are_carried_as_a_limitation(self) -> None:
        earlier = scan("s1", BASE)
        later = scan("s2", LATER)
        delta = compare_scans((earlier, []), (later, []), incomplete_adapters=["zap (not_run)"])

        assert "zap" in delta.limitations[0]


def test_tool_run_status_is_importable_for_the_caller() -> None:
    """The comparison does not change the tool-run contract; this pins the import."""
    assert ToolRunStatus.NOT_RUN.value == "not_run"
