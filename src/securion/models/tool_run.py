"""Tool run record (CLI_AND_DATA_CONTRACTS.md section 4) and sanitisation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field, field_validator

from securion.evidence.redact import MASK, Redactor
from securion.models.common import ToolRunStatus

_SECRET_ARG_MARKERS = ("api.key", "apikey", "api_key", "token", "password", "passwd", "secret")


class ToolRun(BaseModel):
    """One execution of one adapter. Failures stay visible, never silent."""

    tool_run_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scan_id: str | None = None

    adapter_id: str
    tool_name: str
    tool_version: str | None = None

    started_at: datetime | None = None
    finished_at: datetime | None = None
    exit_code: int | None = None
    status: ToolRunStatus = ToolRunStatus.NOT_RUN

    command_metadata: list[str] = Field(default_factory=list)
    stdout_artifact: str | None = None
    stderr_artifact: str | None = None

    error_code: str | None = None
    error_summary: str | None = None

    @field_validator("command_metadata")
    @classmethod
    def _scrub_arguments(cls, value: list[str]) -> list[str]:
        """Tokens passed on a command line must never reach storage or a report."""
        if not value:
            return value
        redactor = Redactor()
        cleaned = redactor.redact_list(value)
        out: list[str] = []
        for arg in cleaned:
            lowered = arg.lower()
            if any(marker in lowered for marker in _SECRET_ARG_MARKERS) and "=" in arg:
                key, _, _rest = arg.partition("=")
                out.append(f"{key}={MASK}")
            else:
                out.append(arg)
        return out

    @field_validator("started_at", "finished_at")
    @classmethod
    def _require_tz(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware (UTC)")
        return value.astimezone(UTC)
