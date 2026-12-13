"""Finding provenance (V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md §5).

A finding's identity — rule, location, asset — says *what* was found. Provenance says
*where it came from*: which engine, its version, the original rule name and severity,
the raw artifact that substantiates it, and how it was detected.

Two properties this model is built around:

- **Nothing is inferred.** A field the engine did not publish stays ``None``. pip-audit
  publishes no severity, so ``engine_severity`` is ``None`` for a pip-audit finding
  rather than the normalised value copied across.
- **It is not part of the fingerprint.** Provenance is metadata about the observation;
  if it entered the fingerprint, upgrading an engine version would report every
  existing finding as new.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator


class FindingMethod(StrEnum):
    """How a finding was detected (V2 §5)."""

    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    SECRET_SCAN = "secret_scan"
    CONFIGURATION_REVIEW = "configuration_review"
    RUNTIME = "runtime"
    MANUAL_ASSISTED = "manual_assisted"


class Provenance(BaseModel):
    """One engine's record of producing a finding.

    A finding carries a *list* of these. When two engines independently report the
    same issue, V2 §6 asks that neither be discarded and that the finding not be made
    more severe merely because more than one tool found it — so there is no "primary"
    source, only the sources.
    """

    model_config = ConfigDict(frozen=True)

    #: Display name of the engine, e.g. `OWASP ZAP`. `SecuriON` for a native check.
    source_engine: str
    source_engine_version: str | None = None

    source_rule_id: str | None = None
    source_rule_name: str | None = None
    #: The engine's own identifier for this observation, when it has one.
    source_finding_id: str | None = None

    #: Path to the raw engine output, relative to the report directory.
    source_artifact: str | None = None
    source_method: FindingMethod | None = None
    #: What was assessed: a URL, a file path, an APK entry.
    source_target: str | None = None
    scan_profile: str | None = None

    observed_at: datetime | None = None

    #: The engine's own labels, kept beside the normalised values. Normalisation is
    #: lossy, and comparing two tools needs both.
    engine_severity: str | None = None
    engine_confidence: str | None = None

    @field_validator("observed_at")
    @classmethod
    def _require_tz(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware (UTC)")
        return value.astimezone(UTC)

    @property
    def is_native(self) -> bool:
        """True for a SecuriON-owned check rather than a wrapped engine."""
        return self.source_engine.strip().lower() == "securion"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_engine": self.source_engine,
            "source_engine_version": self.source_engine_version,
            "source_rule_id": self.source_rule_id,
            "source_rule_name": self.source_rule_name,
            "source_finding_id": self.source_finding_id,
            "source_artifact": self.source_artifact,
            "source_method": self.source_method.value if self.source_method else None,
            "source_target": self.source_target,
            "scan_profile": self.scan_profile,
            "observed_at": self.observed_at.isoformat() if self.observed_at else None,
            "engine_severity": self.engine_severity,
            "engine_confidence": self.engine_confidence,
        }


__all__ = ["FindingMethod", "Provenance"]
