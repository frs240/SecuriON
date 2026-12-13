"""Coverage accounting (V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md §7).

Per-check rows and an honest summary. Two rules shaped this:

- **A check that did not run is never a pass.** `partial`, `timeout` and `error` all
  become `ERROR`: part of a check completing is not the check passing. `cancelled` is
  `NOT_RUN` for the same reason — nothing was assessed.
- **No category-level verdict.** V2 says a category may mix completed and skipped
  checks, so there is nothing truthful to write at category level beyond the rows.

SecuriON's unit of coverage is the adapter: one adapter is one check group, not one
rule. The table states that rather than implying rule-level accounting.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from securion.models import Finding, ToolRun, ToolRunStatus

_STATUS_MAP: dict[ToolRunStatus, str] = {
    ToolRunStatus.SUCCESS: "PASS",
    ToolRunStatus.NOT_RUN: "NOT_RUN",
    ToolRunStatus.ERROR: "ERROR",
    ToolRunStatus.TIMEOUT: "ERROR",
    ToolRunStatus.PARTIAL: "ERROR",
    ToolRunStatus.CANCELLED: "NOT_RUN",
}

_FINISHED = frozenset({"PASS", "FINDING"})

#: Marks "this check made no claim about any category", as opposed to a category name.
_NO_CATEGORY = "—"


@dataclass(frozen=True)
class CoverageRow:
    """One check's line in the coverage table."""

    check_id: str
    category: str
    status: str
    engine: str
    findings: int
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "category": self.category,
            "status": self.status,
            "engine": self.engine,
            "findings": self.findings,
            "reason": self.reason,
        }


def build_coverage(tool_runs: list[ToolRun], findings: list[Finding]) -> list[CoverageRow]:
    """One row per engine run, with the findings attributed to that engine."""
    by_adapter: dict[str, list[Finding]] = {}
    for finding in findings:
        by_adapter.setdefault(finding.source_adapter or "", []).append(finding)

    rows: list[CoverageRow] = []
    for run in tool_runs:
        status = _STATUS_MAP.get(run.status, "ERROR")
        adapter_findings = by_adapter.get(run.adapter_id, [])
        if status == "PASS" and adapter_findings:
            status = "FINDING"
        rows.append(
            CoverageRow(
                check_id=run.adapter_id,
                category=_category_of(adapter_findings),
                status=status,
                engine=run.tool_name,
                findings=len(adapter_findings),
                reason=None if status in _FINISHED else run.error_summary,
            )
        )
    return rows


def summarise(rows: list[CoverageRow]) -> dict[str, Any]:
    """Counts by status, and whether every check finished.

    Zero rows is not "complete": nothing was assessed, which is the opposite of a clean
    result and must not read as one.
    """
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.status] = counts.get(row.status, 0) + 1
    incomplete = [row.check_id for row in rows if row.status not in _FINISHED]
    return {
        "checks": len(rows),
        "by_status": counts,
        "complete": bool(rows) and not incomplete,
        "incomplete_checks": incomplete,
    }


def _category_of(findings: list[Finding]) -> str:
    categories = sorted({f.category for f in findings})
    if not categories:
        return _NO_CATEGORY
    return categories[0] if len(categories) == 1 else "mixed"


__all__ = ["CoverageRow", "build_coverage", "summarise"]
