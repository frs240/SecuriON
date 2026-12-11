"""Scan aggregate model and summary (CLI_AND_DATA_CONTRACTS.md section 4)."""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from securion.models.common import (
    ExecutionStatus,
    ScanStatus,
    Severity,
    TargetType,
    ValidationStatus,
)
from securion.models.finding import Finding

DISCLAIMER = "No findings detected by the checks executed does not prove the target is secure."


class ScanSummary(BaseModel):
    total: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_validation: dict[str, int] = Field(default_factory=dict)
    tests_executed: int = 0
    tests_not_run: int = 0
    tests_unsupported: int = 0
    tests_errored: int = 0
    tests_inconclusive: int = 0


class Scan(BaseModel):
    """Persisted record of one assessment run."""

    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    started_at: datetime | None = None
    finished_at: datetime | None = None

    target_type: TargetType
    target_display: str
    scope_id: str | None = None
    profile: str

    status: ScanStatus = ScanStatus.QUEUED

    tool_versions: dict[str, str] = Field(default_factory=dict)
    ruleset_versions: dict[str, str] = Field(default_factory=dict)
    environment: dict[str, str] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)

    #: Requests the scan made, for a network scan: method, url, status, timing.
    #: Never header values — this is exported into reports.
    audit_log: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("created_at", "started_at", "finished_at")
    @classmethod
    def _require_tz(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware (UTC)")
        return value.astimezone(UTC)

    def summarize(
        self,
        findings: list[Finding],
        tool_runs: list[Any] | None = None,
    ) -> ScanSummary:
        """Counts derived from the persisted results — never re-run the scan."""
        severity = Counter(f.severity.value for f in findings)
        validation = Counter(f.validation_status.value for f in findings)
        summary = ScanSummary(
            total=len(findings),
            by_severity={s.value: severity.get(s.value, 0) for s in Severity},
            by_validation={v.value: validation.get(v.value, 0) for v in ValidationStatus},
        )
        for run in tool_runs or []:
            status = getattr(run, "status", None)
            if status is None:
                continue
            if status.value == ExecutionStatus.NOT_RUN.value:
                summary.tests_not_run += 1
            elif status.value == "error":
                summary.tests_errored += 1
            elif status.value == "success" or status.value == "partial":
                summary.tests_executed += 1
            elif status.value == "timeout":
                summary.tests_errored += 1
        return summary
