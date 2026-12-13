"""Scan comparison (IMPLEMENTATION_PLAN.md Phase 6).

Answers one question: what changed between two scans of the same target. Identity is
the finding fingerprint, which is deliberate — it is the same key deduplication uses,
so "the same issue" means the same thing everywhere in SecuriON.

Two honesty rules shape the output:

- A finding whose line moved is a different fingerprint. It is reported as resolved
  plus new rather than silently matched, because matching by rule id alone would hide
  a genuinely new instance of that rule elsewhere in the file.
- A baseline that did not finish is refused. Comparing against a failed scan would
  present its missing findings as "resolved", which is the opposite of the truth.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from securion.models import Finding, Scan, ScanStatus

#: Baseline statuses a comparison can be drawn from. A scan that failed, was
#: cancelled, or never finished has unknown coverage, so its silences mean nothing.
_COMPARABLE_STATUSES = frozenset({ScanStatus.COMPLETED, ScanStatus.PARTIAL})

#: Worst-first, for reporting the most serious new finding. An unknown severity sorts
#: last: it is unranked, not least important.
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational", "unknown")


@dataclass(frozen=True)
class SeverityChange:
    """One finding present in both scans whose severity moved."""

    finding: Finding
    before: str
    after: str


@dataclass
class Comparison:
    """The delta between two scans, plus what could not be compared."""

    baseline: Scan
    current: Scan
    added: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    persisted: list[Finding] = field(default_factory=list)
    severity_changes: list[SeverityChange] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    @property
    def worst_added_severity(self) -> str | None:
        """The highest severity among new findings, or ``None`` when nothing is new.

        ``None`` is a real answer here: "no new finding" is not "a new finding of
        unknown severity".
        """
        if not self.added:
            return None
        return min((f.severity.value for f in self.added), key=_severity_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": _scan_summary(self.baseline),
            "current": _scan_summary(self.current),
            "counts": {
                "added": len(self.added),
                "resolved": len(self.resolved),
                "persisted": len(self.persisted),
                "severity_changed": len(self.severity_changes),
            },
            "worst_added_severity": self.worst_added_severity,
            "added": [_finding_summary(f) for f in self.added],
            "resolved": [_finding_summary(f) for f in self.resolved],
            "severity_changes": [
                {"before": c.before, "after": c.after, **_finding_summary(c.finding)}
                for c in self.severity_changes
            ],
            "limitations": list(self.limitations),
        }

    def exit_code_findings(self) -> bool:
        """Whether the delta warrants the ``findings`` exit code: something is new."""
        return bool(self.added)


def compare_scans(
    baseline: tuple[Scan, list[Finding]],
    current: tuple[Scan, list[Finding]],
    incomplete_adapters: list[str] | None = None,
) -> Comparison:
    """Compute the delta between two persisted scans.

    ``incomplete_adapters`` names engines that did not finish successfully in one or
    both scans, as ``"<adapter> (<status>)"``. Their findings are absent or partial,
    which can turn a real finding into a false "resolved", so it is recorded as a
    limitation rather than left for the reader to infer.
    """
    earlier_scan, earlier_findings = baseline
    later_scan, later_findings = current

    _require_comparable(earlier_scan, "baseline")
    _require_comparable(later_scan, "current")

    earlier_by_fingerprint = _by_fingerprint(earlier_findings)
    later_by_fingerprint = _by_fingerprint(later_findings)

    comparison = Comparison(baseline=earlier_scan, current=later_scan)

    for fingerprint, finding in later_by_fingerprint.items():
        previous = earlier_by_fingerprint.get(fingerprint)
        if previous is None:
            comparison.added.append(finding)
            continue
        comparison.persisted.append(finding)
        if previous.severity.value != finding.severity.value:
            comparison.severity_changes.append(
                SeverityChange(
                    finding=finding, before=previous.severity.value, after=finding.severity.value
                )
            )

    for fingerprint, finding in earlier_by_fingerprint.items():
        if fingerprint not in later_by_fingerprint:
            comparison.resolved.append(finding)

    comparison.added.sort(key=_sort_key)
    comparison.resolved.sort(key=_sort_key)
    comparison.persisted.sort(key=_sort_key)

    if incomplete_adapters:
        comparison.limitations.append(
            "Engine(s) did not finish successfully in one or both scans, so their "
            "findings may be missing or incomplete and can appear as resolved: "
            + ", ".join(sorted(incomplete_adapters))
        )
    comparison.limitations.append(
        "A finding that moved is a new fingerprint: it appears as both resolved and "
        "new. Read the pair together before treating the resolved entry as a fix."
    )
    return comparison


def render_text(comparison: Comparison, limit: int = 20) -> str:
    """ASCII-only, sectioned report so a pipe and a terminal read the same."""
    delta = comparison.to_dict()["counts"]
    lines = [
        f"Baseline: {_scan_summary(comparison.baseline)['scan_id']} "
        f"({_scan_summary(comparison.baseline)['created_at']})",
        f"Current:  {_scan_summary(comparison.current)['scan_id']} "
        f"({_scan_summary(comparison.current)['created_at']})",
        "",
        f"New: {delta['added']}  Resolved: {delta['resolved']}  "
        f"Persisted: {delta['persisted']}  Severity changed: {delta['severity_changed']}",
        "",
    ]

    for title, findings in (
        ("New findings", comparison.added),
        ("Resolved findings", comparison.resolved),
    ):
        lines.append(f"{title} ({len(findings)}):")
        if not findings:
            lines.append("  (none)")
        for finding in findings[:limit]:
            lines.append(f"  [{finding.severity.value}] {_describe(finding)}")
        if len(findings) > limit:
            lines.append(f"  ... and {len(findings) - limit} more")
        lines.append("")

    lines.append(f"Persisted findings ({len(comparison.persisted)}):")
    if not comparison.persisted:
        lines.append("  (none)")
    for finding in comparison.persisted[:limit]:
        lines.append(f"  [{finding.severity.value}] {_describe(finding)}")
    if len(comparison.persisted) > limit:
        lines.append(f"  ... and {len(comparison.persisted) - limit} more")

    if comparison.limitations:
        lines += ["", "Limitations:"]
        lines += [f"  - {note}" for note in comparison.limitations]
    return "\n".join(lines)


def _require_comparable(scan: Scan, role: str) -> None:
    if scan.status not in _COMPARABLE_STATUSES:
        raise ValueError(
            f"{role} scan {scan.scan_id} has status {scan.status.value!r}; only a "
            f"completed or partial scan can be compared. An unfinished scan's missing "
            f"findings would be reported as resolved."
        )


def _by_fingerprint(findings: list[Finding]) -> dict[str, Finding]:
    """Key by fingerprint, keeping the first per key so the delta is deterministic."""
    mapping: dict[str, Finding] = {}
    for finding in findings:
        mapping.setdefault(finding.fingerprint, finding)
    return mapping


def _severity_rank(severity: str) -> int:
    try:
        return _SEVERITY_ORDER.index(severity)
    except ValueError:  # pragma: no cover - Severity is a closed enum
        return len(_SEVERITY_ORDER)


def _sort_key(finding: Finding) -> tuple[int, str, int, str]:
    location = finding.code_location
    return (
        _severity_rank(finding.severity.value),
        location.file_path if location else (finding.location or ""),
        location.start_line if location and location.start_line is not None else 0,
        finding.source_rule_id or finding.title,
    )


def _describe(finding: Finding) -> str:
    location = finding.code_location
    where = (
        f"{location.file_path}:{location.start_line}"
        if location and location.start_line is not None
        else (finding.location or finding.asset_id)
    )
    return f"{finding.source_rule_id or finding.title} at {where}"


def _finding_summary(finding: Finding) -> dict[str, Any]:
    location = finding.code_location
    return {
        "fingerprint": finding.fingerprint,
        "rule_id": finding.source_rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "location": _describe(finding),
        "file_path": location.file_path if location else None,
        "start_line": location.start_line if location else None,
    }


def _scan_summary(scan: Scan) -> dict[str, Any]:
    created: datetime = scan.created_at
    return {
        "scan_id": scan.scan_id,
        "created_at": created.isoformat(),
        "target": scan.target_display,
        "status": scan.status.value,
    }


__all__ = ["Comparison", "SeverityChange", "compare_scans", "render_text"]
