"""Cross-engine correlation (V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md §6).

When two engines report the same underlying issue, V2 asks that neither report be
discarded, that a group be formed, that the engines be named, and that severity not be
inflated because more than one tool agreed.

The match key is deliberately objective. It is
``(file path, start line, category)``:

- **Not the rule id** — engines name the same issue differently, so a shared rule id
  would never match across tools.
- **Not the title** — V2 states plainly that similar titles are insufficient. Titles are
  prose, and two unrelated findings can read alike.
- **Not the fingerprint** — that is the identity of one engine's finding; two engines
  cannot share it by construction.

A finding without a location is never grouped: there is nothing objective left to match
on, and falling back to a title is the thing the spec forbids.

Grouping is an index, not a merge. Every finding stays in the scan with its own evidence
and rule id; the group holds references.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from securion.models import Confidence, Finding, Severity

#: Worst-first, matching `Finding`. Used to pick the group's severity without
#: escalating beyond what any single engine asserted.
_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFORMATIONAL,
    Severity.UNKNOWN,
)

#: Weakest-first for confidence, so the group reports the least any engine was sure of.
_CONFIDENCE_ORDER: tuple[Confidence, ...] = (
    Confidence.LOW,
    Confidence.MEDIUM,
    Confidence.HIGH,
)


@dataclass(frozen=True)
class CorrelationGroup:
    """One issue that more than one engine reported."""

    members: list[Finding]
    key: tuple[str, int, str]

    @property
    def engines(self) -> list[str]:
        """The engines that independently reported this issue, sorted."""
        return sorted({m.source_adapter for m in self.members if m.source_adapter})

    @property
    def severity(self) -> Severity:
        """The most severe single assessment.

        Not inflation: the value is one an engine actually asserted. Two engines
        agreeing on `high` gives `high`, which is the point — agreement is corroboration
        for the reader, not grounds for escalation.
        """
        ranked = [m.severity for m in self.members]
        return min(ranked, key=_severity_rank)

    @property
    def confidence(self) -> Confidence:
        """The weakest engine's confidence: the group is only as certain as the least
        certain report that formed it."""
        ranked = [m.confidence for m in self.members]
        return min(ranked, key=_confidence_rank)

    @property
    def location(self) -> str:
        path, line, _ = self.key
        return f"{path}:{line}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "correlated",
            "location": self.location,
            "file_path": self.key[0],
            "start_line": self.key[1],
            "category": self.key[2],
            "engines": self.engines,
            "engine_count": len(self.engines),
            "member_count": len(self.members),
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "finding_ids": [m.finding_id for m in self.members],
            "rule_ids": sorted({m.source_rule_id for m in self.members if m.source_rule_id}),
            "severities_by_engine": {
                m.source_adapter: m.severity.value
                for m in sorted(self.members, key=lambda f: f.source_adapter)
            },
        }


def correlate(findings: list[Finding]) -> list[CorrelationGroup]:
    """Group findings that more than one engine reported.

    Returns only groups of two or more: a group of one would add a layer with nothing
    in it. The input list is not modified — the group indexes it.
    """
    buckets: dict[tuple[str, int, str], list[Finding]] = {}
    for finding in findings:
        key = _match_key(finding)
        if key is None:
            continue
        buckets.setdefault(key, []).append(finding)

    groups = [
        CorrelationGroup(members=members, key=key)
        for key, members in buckets.items()
        if len({m.source_adapter for m in members}) > 1
    ]
    # Stable order: most engines first, then by location, so two runs agree.
    groups.sort(key=lambda g: (-len(g.engines), g.key[0], g.key[1], g.key[2]))
    return groups


def _match_key(finding: Finding) -> tuple[str, int, str] | None:
    location = finding.code_location
    if location is None or location.start_line is None:
        return None
    return (location.file_path, location.start_line, finding.category)


def _severity_rank(severity: Severity) -> int:
    try:
        return _SEVERITY_ORDER.index(severity)
    except ValueError:  # pragma: no cover - Severity is a closed enum
        return len(_SEVERITY_ORDER)


def _confidence_rank(confidence: Confidence) -> int:
    try:
        return _CONFIDENCE_ORDER.index(confidence)
    except ValueError:  # pragma: no cover - Confidence is a closed enum
        return 0


__all__ = ["CorrelationGroup", "correlate"]
