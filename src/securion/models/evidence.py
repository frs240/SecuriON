"""Evidence model (CLI_AND_DATA_CONTRACTS.md section 4)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field, field_validator

from securion.models.common import EvidenceKind


class Evidence(BaseModel):
    """Minimal sanitised proof for a finding. Never holds the secret itself."""

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scan_id: str | None = None
    finding_id: str | None = None

    kind: EvidenceKind
    summary: str

    artifact_path: str | None = None
    sha256: str | None = None

    redactions: list[str] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    #: Sensitive evidence is kept locally but excluded from exports by default.
    sensitive: bool = False

    @field_validator("artifact_path")
    @classmethod
    def _relative_artifact(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip().replace("\\", "/")
        if text.startswith(("/", "//")) or (len(text) > 2 and text[1] == ":"):
            raise ValueError("artifact_path must be relative to the evidence root")
        return text

    @field_validator("sha256")
    @classmethod
    def _hex_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value.lower()):
            raise ValueError("sha256 must be a 64-character hex digest")
        return value.lower()

    @field_validator("collected_at")
    @classmethod
    def _require_tz(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("collected_at must be timezone-aware (UTC)")
        return value.astimezone(UTC)

    @property
    def exportable(self) -> bool:
        return not self.sensitive
