"""Shared value objects: the wire-level enums from CLI_AND_DATA_CONTRACTS.md section 4."""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ValidationStatus(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    NEEDS_REVIEW = "needs_review"
    REJECTED = "rejected"


class ExecutionStatus(StrEnum):
    PASS = "pass"
    FINDING = "finding"
    NOT_RUN = "not_run"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"
    UNSUPPORTED = "unsupported"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TargetType(StrEnum):
    WEB = "web"
    API = "api"
    CODEBASE = "codebase"
    ANDROID_APK = "android_apk"
    ANDROID_SOURCE = "android_source"
    ANDROID_RUNTIME = "android_runtime"


class ToolRunStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    NOT_RUN = "not_run"
    ERROR = "error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class EvidenceKind(StrEnum):
    HTTP_METADATA = "http_metadata"
    CODE_LOCATION = "code_location"
    MANIFEST_VALUE = "manifest_value"
    TOOL_EXCERPT = "tool_excerpt"
    RUNTIME_OBSERVATION = "runtime_observation"
    TEST_RESULT = "test_result"
