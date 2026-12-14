"""Coverage accounting (V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md §7).

The contract this must not break: **a check that did not run is never reported as a
pass.** V2 is explicit that a category may contain checks of different statuses, so
there is no category-level verdict to give — only per-check rows and an honest summary.

SecuriON's unit of coverage is the adapter. One adapter is one check group, not one
rule. The table says that rather than implying rule-level accounting that does not
exist.
"""

from __future__ import annotations

from securion.models import Finding, ToolRun, ToolRunStatus
from securion.reporting.coverage import build_coverage, summarise


def run(adapter_id: str, status: ToolRunStatus, *, summary: str | None = None) -> ToolRun:
    return ToolRun(
        adapter_id=adapter_id,
        tool_name=f"{adapter_id} engine",
        status=status,
        error_summary=summary,
    )


def finding(adapter: str, category: str = "injection") -> Finding:
    return Finding(title="t", category=category, asset_id="a.py", source_adapter=adapter)


class TestPerCheckRows:
    def test_a_successful_check_with_findings_is_a_finding(self) -> None:
        rows = build_coverage([run("semgrep", ToolRunStatus.SUCCESS)], [finding("semgrep")])

        assert rows[0].status == "FINDING"
        assert rows[0].findings == 1

    def test_a_successful_check_without_findings_is_a_pass(self) -> None:
        """An engine that ran and found nothing is a real clean result — the only
        case where `PASS` is a true statement."""
        rows = build_coverage([run("semgrep", ToolRunStatus.SUCCESS)], [])

        assert rows[0].status == "PASS"
        assert rows[0].findings == 0

    def test_a_skipped_check_is_not_run_with_its_reason(self) -> None:
        rows = build_coverage(
            [run("semgrep", ToolRunStatus.NOT_RUN, summary="semgrep not found")], []
        )

        assert rows[0].status == "NOT_RUN"
        assert rows[0].reason == "semgrep not found"

    def test_a_crashed_check_is_an_error(self) -> None:
        rows = build_coverage([run("zap", ToolRunStatus.ERROR, summary="boom")], [])

        assert rows[0].status == "ERROR"
        assert rows[0].reason == "boom"

    def test_a_partial_run_is_an_error_not_a_pass(self) -> None:
        """Half a check is not a passing check."""
        rows = build_coverage([run("zap", ToolRunStatus.PARTIAL, summary="half")], [])

        assert rows[0].status == "ERROR"

    def test_a_timeout_is_an_error(self) -> None:
        rows = build_coverage([run("zap", ToolRunStatus.TIMEOUT, summary="slow")], [])

        assert rows[0].status == "ERROR"

    def test_a_cancelled_check_is_not_run(self) -> None:
        rows = build_coverage([run("zap", ToolRunStatus.CANCELLED)], [])

        assert rows[0].status == "NOT_RUN"

    def test_a_not_run_check_with_findings_is_still_not_run(self) -> None:
        """Status reflects the run, never the presence of findings."""
        rows = build_coverage(
            [run("part", ToolRunStatus.NOT_RUN, summary="skipped")], [finding("part")]
        )

        assert rows[0].status == "NOT_RUN"


class TestRowContent:
    def test_engine_name_is_the_display_name(self) -> None:
        rows = build_coverage([run("semgrep", ToolRunStatus.SUCCESS)], [])

        assert rows[0].engine == "semgrep engine"

    def test_category_comes_from_the_findings(self) -> None:
        rows = build_coverage(
            [run("semgrep", ToolRunStatus.SUCCESS)],
            [finding("semgrep", "injection"), finding("semgrep", "injection")],
        )

        assert rows[0].category == "injection"

    def test_a_check_spanning_categories_says_mixed(self) -> None:
        rows = build_coverage(
            [run("multi", ToolRunStatus.SUCCESS)],
            [finding("multi", "injection"), finding("multi", "secrets")],
        )

        assert rows[0].category == "mixed"

    def test_a_clean_check_has_no_category_to_claim(self) -> None:
        rows = build_coverage([run("semgrep", ToolRunStatus.SUCCESS)], [])

        assert rows[0].category == "—"

    def test_rows_serialise_for_the_json_report(self) -> None:
        payload = build_coverage([run("semgrep", ToolRunStatus.NOT_RUN, summary="missing")], [])[
            0
        ].to_dict()

        assert payload == {
            "check_id": "semgrep",
            "category": "—",
            "status": "NOT_RUN",
            "engine": "semgrep engine",
            "findings": 0,
            "reason": "missing",
        }


class TestSummary:
    def test_counts_each_status(self) -> None:
        rows = build_coverage(
            [
                run("a", ToolRunStatus.SUCCESS),
                run("b", ToolRunStatus.NOT_RUN),
                run("c", ToolRunStatus.ERROR),
            ],
            [],
        )
        summary = summarise(rows)

        assert summary["checks"] == 3
        assert summary["by_status"] == {"PASS": 1, "NOT_RUN": 1, "ERROR": 1}

    def test_complete_only_when_every_check_finished(self) -> None:
        clean = summarise(build_coverage([run("a", ToolRunStatus.SUCCESS)], []))
        partial = summarise(
            build_coverage([run("a", ToolRunStatus.SUCCESS), run("b", ToolRunStatus.NOT_RUN)], [])
        )

        assert clean["complete"] is True
        assert partial["complete"] is False
        assert partial["incomplete_checks"] == ["b"]

    def test_a_finding_check_still_counts_as_complete(self) -> None:
        summary = summarise(build_coverage([run("a", ToolRunStatus.SUCCESS)], [finding("a")]))

        assert summary["complete"] is True

    def test_no_runs_is_not_complete(self) -> None:
        """Zero checks is not 'everything passed'; it is 'nothing was assessed'."""
        summary = summarise([])

        assert summary["checks"] == 0
        assert summary["complete"] is False
