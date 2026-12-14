"""Cross-engine correlation (V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md §6).

When more than one engine reports the same underlying issue, V2 asks that every engine's
finding and provenance be kept, that a group be formed, that the engines be shown, and
that the severity not be inflated because more than one tool agreed.

Two rules make this safe to ship:

- **The match key is objective.** V2 forbids merging on similar titles. Two findings
  group only when they name the same file, the same start line and the same category —
  a rule id differs between engines, so it cannot be part of the key, and a title is
  prose.
- **Nothing is merged away.** Every finding stays in the scan with its own evidence and
  rule id. The group is an index over them, not a replacement.
"""

from __future__ import annotations

from securion.analysis.correlate import correlate
from securion.models import CodeLocation, Finding, Severity


def finding(
    rule: str,
    *,
    engine: str = "semgrep",
    line: int = 10,
    path: str = "app.py",
    category: str = "injection",
    severity: Severity = Severity.HIGH,
) -> Finding:
    return Finding(
        title=f"{rule} in {path}",
        category=category,
        asset_id=path,
        source_adapter=engine,
        source_rule_id=rule,
        severity=severity,
        code_location=CodeLocation(file_path=path, start_line=line),
    )


class TestGrouping:
    def test_two_engines_on_the_same_line_and_category_group(self) -> None:
        findings = [
            finding("sec.a", engine="semgrep"),
            finding("zap.1", engine="zap"),
        ]

        groups = correlate(findings)

        assert len(groups) == 1
        assert groups[0].engines == ["semgrep", "zap"]
        assert len(groups[0].members) == 2

    def test_a_single_finding_forms_no_group(self) -> None:
        """A group of one is not a correlation; reporting it would add a layer that
        says nothing."""
        assert correlate([finding("sec.a")]) == []

    def test_different_lines_do_not_group(self) -> None:
        findings = [finding("sec.a", line=10), finding("zap.1", engine="zap", line=44)]

        assert correlate(findings) == []

    def test_different_files_do_not_group(self) -> None:
        findings = [
            finding("sec.a", path="a.py"),
            finding("zap.1", engine="zap", path="b.py"),
        ]

        assert correlate(findings) == []

    def test_different_categories_do_not_group(self) -> None:
        """The same line can carry two unrelated issues."""
        findings = [
            finding("sec.a", category="injection"),
            finding("zap.1", engine="zap", category="headers"),
        ]

        assert correlate(findings) == []

    def test_similar_titles_are_not_enough(self) -> None:
        """V2 §6 is explicit: title similarity must not merge findings."""
        first = finding("sec.a", line=1).model_copy(update={"title": "Possible SQL injection"})
        second = finding("zap.1", engine="zap", line=99).model_copy(
            update={"title": "Possible SQL injection"}
        )
        assert first.title == second.title

        assert correlate([first, second]) == []

    def test_three_engines_group_together(self) -> None:
        groups = correlate(
            [
                finding("sec.a"),
                finding("zap.1", engine="zap"),
                finding("mobsf.1", engine="mobsf"),
            ]
        )

        assert len(groups) == 1
        assert groups[0].engines == ["mobsf", "semgrep", "zap"]

    def test_two_separate_groups_are_both_returned(self) -> None:
        groups = correlate(
            [
                finding("sec.a", line=10),
                finding("zap.1", engine="zap", line=10),
                finding("sec.b", line=50, path="other.py"),
                finding("zap.2", engine="zap", line=50, path="other.py"),
            ]
        )

        assert len(groups) == 2

    def test_findings_without_a_location_never_group(self) -> None:
        """Without a location there is nothing objective to match on, and matching on
        the title is exactly what V2 forbids."""
        without = [
            Finding(
                title="same words", category="injection", asset_id="a", source_adapter="semgrep"
            ),
            Finding(title="same words", category="injection", asset_id="a", source_adapter="zap"),
        ]

        assert correlate(without) == []


class TestGroupContent:
    def test_members_keep_their_own_rule_ids(self) -> None:
        """V2 §6: retain separate source rule IDs."""
        groups = correlate([finding("sec.a"), finding("zap.1", engine="zap")])

        assert {m.source_rule_id for m in groups[0].members} == {"sec.a", "zap.1"}

    def test_the_group_does_not_inflate_severity(self) -> None:
        """Two engines agreeing on HIGH is still HIGH. Inflation would be escalating
        because of agreement, which the spec forbids."""
        groups = correlate(
            [
                finding("sec.a", severity=Severity.HIGH),
                finding("zap.1", engine="zap", severity=Severity.HIGH),
            ]
        )

        assert groups[0].severity is Severity.HIGH

    def test_the_group_takes_the_most_severe_single_assessment(self) -> None:
        """Not inflation: no engine said CRITICAL, so the group does not either."""
        groups = correlate(
            [
                finding("sec.a", severity=Severity.LOW),
                finding("zap.1", engine="zap", severity=Severity.HIGH),
            ]
        )

        assert groups[0].severity is Severity.HIGH

    def test_the_group_is_serialisable(self) -> None:
        payload = correlate([finding("sec.a"), finding("zap.1", engine="zap")])[0].to_dict()

        assert payload["engines"] == ["semgrep", "zap"]
        assert payload["member_count"] == 2
        assert payload["status"] == "correlated"
        assert payload["location"] == "app.py:10"

    def test_the_group_keeps_finding_ids_so_a_reviewer_can_open_them(self) -> None:
        """V2 §6: allow reviewers to inspect the raw engine findings."""
        members = [finding("sec.a"), finding("zap.1", engine="zap")]
        payload = correlate(members)[0].to_dict()

        assert set(payload["finding_ids"]) == {m.finding_id for m in members}


class TestStability:
    def test_the_result_does_not_depend_on_input_order(self) -> None:
        a = finding("sec.a")
        b = finding("zap.1", engine="zap")

        forward = correlate([a, b])[0].to_dict()
        backward = correlate([b, a])[0].to_dict()

        assert forward["engines"] == backward["engines"]
        assert forward["severity"] == backward["severity"]

    def test_the_input_findings_are_not_modified(self) -> None:
        """Correlation is an index over the scan, not a transformation of it."""
        findings = [finding("sec.a"), finding("zap.1", engine="zap")]
        before = [f.model_dump() for f in findings]

        correlate(findings)

        assert [f.model_dump() for f in findings] == before

    def test_no_findings_is_no_groups(self) -> None:
        assert correlate([]) == []
