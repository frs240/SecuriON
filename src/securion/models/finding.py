"""Finding model (CLI_AND_DATA_CONTRACTS.md section 4)."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from securion.evidence.redact import Redactor
from securion.models.common import (
    Confidence,
    ExecutionStatus,
    Severity,
    ValidationStatus,
)
from securion.models.location import CodeLocation
from securion.models.provenance import Provenance

#: Bumped when the fingerprint recipe changes, so old and new IDs never collide.
FINGERPRINT_VERSION = "v1"

_FINGERPRINT_DELIMITER = "\x1f"


class Finding(BaseModel):
    """A single security observation, normalised from any adapter."""

    model_config = ConfigDict(validate_assignment=False)

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scan_id: str | None = None
    fingerprint: str = ""

    title: str
    description: str = ""
    impact: str = ""
    recommendation: str = ""

    category: str
    sub_category: str | None = None

    asset_id: str
    location: str | None = None
    code_location: CodeLocation | None = None

    severity: Severity = Severity.UNKNOWN
    confidence: Confidence = Confidence.LOW
    validation_status: ValidationStatus = ValidationStatus.POTENTIAL
    execution_status: ExecutionStatus = ExecutionStatus.FINDING

    source_adapter: str = "securion"
    source_rule_id: str | None = None
    source_tool_version: str | None = None

    #: Where each engine's report of this finding came from. A list because V2 §6
    #: keeps every independent source rather than choosing one arbitrarily.
    #: Deliberately excluded from the fingerprint: upgrading an engine must not make
    #: an existing finding look new.
    provenance: list[Provenance] = Field(default_factory=list)

    references: list[dict[str, Any]] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss: dict[str, Any] | None = None

    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))

    false_positive_reason: str | None = None

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _require_tz(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware (UTC)")
        return value.astimezone(UTC)

    @field_validator("evidence_ids")
    @classmethod
    def _canonical_evidence_order(cls, value: list[str]) -> list[str]:
        """Order must not affect the fingerprint."""
        return sorted(set(value))

    def model_post_init(self, __context: object) -> None:
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", self.compute_fingerprint())

    def compute_fingerprint(self) -> str:
        """Deterministic deduplication key.

        Built from identity-defining fields only: the rule that fired, where it
        fired, and on which asset. Evidence order, timestamps and severity are
        deliberately excluded so the same issue keeps one ID across runs.
        """
        loc = self.code_location
        parts = [
            FINGERPRINT_VERSION,
            self.source_adapter,
            self.source_rule_id or "",
            self.category,
            self.sub_category or "",
            self.asset_id,
            self.location or "",
            loc.file_path if loc else "",
            "" if loc is None or loc.start_line is None else str(loc.start_line),
            "" if loc is None or loc.start_column is None else str(loc.start_column),
        ]
        digest = hashlib.sha256(_FINGERPRINT_DELIMITER.join(parts).encode("utf-8"))
        return digest.hexdigest()[:32]

    @property
    def location_available(self) -> bool:
        if self.code_location is not None:
            return self.code_location.location_available
        return bool(self.location)

    def redacted(self, redactor: Redactor) -> Finding:
        """A copy with secret text masked, safe for terminal/report/log output."""
        data = self.model_dump()
        for key in ("title", "description", "impact", "recommendation", "location"):
            if data.get(key):
                data[key] = redactor.redact_text(data[key])
        return Finding(**data)
