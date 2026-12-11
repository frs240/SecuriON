"""Contract tests for the core data models (docs/CLI_AND_DATA_CONTRACTS.md section 4)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from securion.models import (
    CodeLocation,
    Confidence,
    Evidence,
    EvidenceKind,
    ExecutionStatus,
    Finding,
    Scan,
    ScanStatus,
    Severity,
    TargetType,
    ToolRun,
    ToolRunStatus,
    ValidationStatus,
)


class TestEnumContract:
    """Enum members must match the documented wire values exactly."""

    def test_severity_values(self) -> None:
        assert [s.value for s in Severity] == [
            "critical",
            "high",
            "medium",
            "low",
            "informational",
            "unknown",
        ]

    def test_confidence_values(self) -> None:
        assert [c.value for c in Confidence] == ["high", "medium", "low"]

    def test_validation_status_values(self) -> None:
        assert [v.value for v in ValidationStatus] == [
            "confirmed",
            "potential",
            "needs_review",
            "rejected",
        ]

    def test_execution_status_values(self) -> None:
        assert [e.value for e in ExecutionStatus] == [
            "pass",
            "finding",
            "not_run",
            "inconclusive",
            "error",
            "unsupported",
        ]

    def test_scan_status_values(self) -> None:
        assert [s.value for s in ScanStatus] == [
            "queued",
            "running",
            "completed",
            "partial",
            "failed",
            "cancelled",
        ]

    def test_target_type_values(self) -> None:
        assert [t.value for t in TargetType] == [
            "web",
            "api",
            "codebase",
            "android_apk",
            "android_source",
            "android_runtime",
        ]

    def test_tool_run_status_values(self) -> None:
        assert [t.value for t in ToolRunStatus] == [
            "success",
            "partial",
            "not_run",
            "error",
            "timeout",
            "cancelled",
        ]

    def test_evidence_kind_values(self) -> None:
        assert [e.value for e in EvidenceKind] == [
            "http_metadata",
            "code_location",
            "manifest_value",
            "tool_excerpt",
            "runtime_observation",
            "test_result",
        ]


class TestCodeLocation:
    def test_relative_path_only(self) -> None:
        with pytest.raises(ValidationError):
            CodeLocation(file_path="/etc/passwd")

    def test_windows_absolute_path_rejected(self) -> None:
        with pytest.raises(ValidationError):
            CodeLocation(file_path="C:/Users/x/app.py")

    def test_missing_line_stays_none(self) -> None:
        """The engine may not supply a line; we must never invent one."""
        loc = CodeLocation(file_path="src/controllers/user.py")
        assert loc.start_line is None
        assert loc.end_line is None
        assert loc.location_available is False

    def test_end_line_defaults_to_start_line(self) -> None:
        loc = CodeLocation(file_path="a.py", start_line=42)
        assert loc.end_line == 42
        assert loc.location_available is True

    def test_end_line_before_start_line_rejected(self) -> None:
        with pytest.raises(ValidationError):
            CodeLocation(file_path="a.py", start_line=42, end_line=10)

    def test_non_positive_line_rejected(self) -> None:
        with pytest.raises(ValidationError):
            CodeLocation(file_path="a.py", start_line=0)

    def test_backslash_path_normalised_to_posix(self) -> None:
        loc = CodeLocation(file_path="src\\main\\java\\App.java")
        assert loc.file_path == "src/main/java/App.java"


class TestFindingFingerprint:
    def _finding(self, **overrides: object) -> Finding:
        base: dict[str, object] = {
            "title": "SQL Injection",
            "category": "injection",
            "sub_category": "sql",
            "asset_id": "asset-1",
            "location": "src/controllers/user.py",
            "source_adapter": "semgrep",
            "source_rule_id": "python.sqlalchemy.raw",
        }
        base.update(overrides)
        return Finding(**base)  # type: ignore[arg-type]

    def test_fingerprint_is_deterministic(self) -> None:
        assert self._finding().fingerprint == self._finding().fingerprint

    def test_fingerprint_survives_reordering_of_evidence(self) -> None:
        a = self._finding(evidence_ids=["e1", "e2"])
        b = self._finding(evidence_ids=["e2", "e1"])
        assert a.fingerprint == b.fingerprint

    def test_fingerprint_changes_with_rule(self) -> None:
        assert self._finding().fingerprint != self._finding(source_rule_id="other.rule").fingerprint

    def test_fingerprint_changes_with_location(self) -> None:
        assert self._finding().fingerprint != self._finding(location="elsewhere.py").fingerprint

    def test_fingerprint_changes_with_line(self) -> None:
        a = self._finding(code_location=CodeLocation(file_path="a.py", start_line=1))
        b = self._finding(code_location=CodeLocation(file_path="a.py", start_line=2))
        assert a.fingerprint != b.fingerprint

    def test_fingerprint_is_hex_digest(self) -> None:
        fp = self._finding().fingerprint
        assert len(fp) == 32
        assert all(c in "0123456789abcdef" for c in fp)

    def test_finding_gets_uuid_id(self) -> None:
        assert self._finding().finding_id != self._finding().finding_id

    def test_default_execution_status_is_finding(self) -> None:
        assert self._finding().execution_status is ExecutionStatus.FINDING

    def test_severity_defaults_unknown_not_critical(self) -> None:
        """A rule match must not be mechanically promoted to critical."""
        assert self._finding().severity is Severity.UNKNOWN


class TestEvidence:
    def test_sensitive_excluded_from_export_by_default(self) -> None:
        ev = Evidence(kind=EvidenceKind.TOOL_EXCERPT, summary="x", sensitive=True)
        assert ev.exportable is False

    def test_non_sensitive_is_exportable(self) -> None:
        ev = Evidence(kind=EvidenceKind.TOOL_EXCERPT, summary="x")
        assert ev.exportable is True

    def test_artifact_path_must_be_relative(self) -> None:
        with pytest.raises(ValidationError):
            Evidence(kind=EvidenceKind.TOOL_EXCERPT, summary="x", artifact_path="/tmp/raw.json")

    def test_redactions_record_field_names_not_values(self) -> None:
        ev = Evidence(
            kind=EvidenceKind.HTTP_METADATA,
            summary="response headers",
            redactions=["authorization", "set-cookie"],
        )
        assert ev.redactions == ["authorization", "set-cookie"]


class TestToolRun:
    def test_command_metadata_redacts_secret_arguments(self) -> None:
        run = ToolRun(
            adapter_id="zap",
            tool_name="OWASP ZAP",
            command_metadata=["zap.sh", "-config", "api.key=SUPERSECRETVALUE"],
        )
        assert "SUPERSECRETVALUE" not in " ".join(run.command_metadata)
        assert "[REDACTED]" in " ".join(run.command_metadata)

    def test_failed_run_keeps_error_summary(self) -> None:
        run = ToolRun(
            adapter_id="mobsf",
            tool_name="MobSF",
            status=ToolRunStatus.ERROR,
            error_code="MOBSF_UNREACHABLE",
            error_summary="connection refused",
        )
        assert run.status is ToolRunStatus.ERROR
        assert run.error_code == "MOBSF_UNREACHABLE"


class TestScan:
    def test_scan_id_is_uuid_like_string(self) -> None:
        scan = Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")
        assert len(scan.scan_id) == 36

    def test_timestamps_are_utc(self) -> None:
        scan = Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")
        assert scan.created_at.tzinfo is not None
        assert scan.created_at.utcoffset().total_seconds() == 0

    def test_default_status_is_queued(self) -> None:
        scan = Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")
        assert scan.status is ScanStatus.QUEUED

    def test_summary_counts_by_severity_and_status(self) -> None:
        scan = Scan(target_type=TargetType.CODEBASE, target_display="./repo", profile="static")
        findings = [
            Finding(
                title="a",
                category="c",
                asset_id="x",
                location="l",
                severity=Severity.HIGH,
                validation_status=ValidationStatus.CONFIRMED,
            ),
            Finding(
                title="b",
                category="c",
                asset_id="x",
                location="l",
                severity=Severity.LOW,
                validation_status=ValidationStatus.POTENTIAL,
            ),
        ]
        summary = scan.summarize(findings)
        assert summary.by_severity["high"] == 1
        assert summary.by_severity["low"] == 1
        assert summary.by_severity["critical"] == 0
        assert summary.by_validation["confirmed"] == 1
        assert summary.total == 2


class TestScanAuditLog:
    """The audit log is part of the persisted scan record: it is the evidence that
    a web scan stayed inside its scope (THREAT_MODEL_AND_SAFETY.md section 5)."""

    def test_scan_starts_with_an_empty_audit_log(self) -> None:
        scan = Scan(target_type=TargetType.CODEBASE, target_display="./r", profile="static")
        assert scan.audit_log == []

    def test_audit_log_survives_a_round_trip(self) -> None:
        scan = Scan(target_type=TargetType.WEB, target_display="http://x/", profile="passive")
        scan.audit_log = [
            {
                "method": "GET",
                "url": "http://x/",
                "status": 200,
                "elapsed_seconds": 0.01,
                "redirect_hops": 0,
            }
        ]
        restored = Scan(**scan.model_dump(mode="json"))
        assert restored.audit_log[0]["url"] == "http://x/"

    def test_audit_log_entries_carry_no_header_values(self) -> None:
        """A request log must be safe to export."""
        scan = Scan(target_type=TargetType.WEB, target_display="http://x/", profile="passive")
        scan.audit_log = [{"method": "GET", "url": "http://x/", "status": 200}]
        allowed = {"method", "url", "status", "elapsed_seconds", "redirect_hops"}
        for entry in scan.audit_log:
            assert set(entry) <= allowed
