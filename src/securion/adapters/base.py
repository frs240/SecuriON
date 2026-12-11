"""Adapter contract (ARCHITECTURE.md section 4).

Every external engine sits behind this interface. The orchestrator depends on the
contract, never on ZAP, MobSF, Semgrep or pip-audit internals.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from securion.models import Evidence, Finding, ToolRunStatus


class AdapterCapability(StrEnum):
    """What an adapter can do. Kept coarse: the security test matrix is the detail."""

    SAST = "sast"
    SECRETS = "secrets"
    SCA = "sca"
    ANDROID_MANIFEST = "android_manifest"
    WEB_DAST = "web_dast"
    WEB_PASSIVE = "web_passive"
    MOBILE_STATIC = "mobile_static"
    MOBILE_RUNTIME = "mobile_runtime"


#: Capabilities that necessarily touch the target over the network.
NETWORK_CAPABILITIES: frozenset[AdapterCapability] = frozenset(
    {AdapterCapability.WEB_DAST, AdapterCapability.WEB_PASSIVE, AdapterCapability.MOBILE_RUNTIME}
)


class AdapterConfigError(ValueError):
    """Configuration supplied to an adapter is invalid."""


@dataclass(frozen=True)
class Availability:
    """Whether an engine can actually be run, and why not if it cannot."""

    is_available: bool
    found_at: str | None = None
    version: str | None = None
    reason: str = ""

    @classmethod
    def available(cls, *, found_at: str, version: str | None = None) -> Availability:
        return cls(is_available=True, found_at=found_at, version=version)

    @classmethod
    def unavailable(cls, reason: str) -> Availability:
        return cls(is_available=False, reason=reason)


@dataclass(frozen=True)
class AdapterDescriptor:
    """Static declaration of what an adapter is and what it needs.

    ``requires_network`` and ``active`` are not documentation: a mismatch between
    the declared capabilities and the declared network behaviour raises, because a
    network adapter mislabelled as local would slip past the scope gate.
    """

    adapter_id: str
    display_name: str
    version: str
    capabilities: frozenset[AdapterCapability]
    target_types: frozenset[str]
    requires_network: bool
    active: bool
    executable_names: tuple[str, ...] = ()
    requires_tools: tuple[str, ...] = ()
    execution_timeout_seconds: float = 300.0
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.adapter_id.strip():
            raise ValueError("adapter_id must not be empty")
        if not self.capabilities:
            raise ValueError("adapter must declare at least one capability")
        if not self.target_types:
            raise ValueError("adapter must declare at least one target type")
        needs_network = bool(self.capabilities & NETWORK_CAPABILITIES)
        if needs_network and not self.requires_network:
            raise ValueError(
                f"adapter {self.adapter_id!r} declares network capabilities "
                f"({', '.join(sorted(c.value for c in self.capabilities & NETWORK_CAPABILITIES))}) "
                "but requires_network is False"
            )
        if self.active and not self.requires_network:
            raise ValueError(
                f"adapter {self.adapter_id!r} is marked active but declares no network behaviour"
            )
        if self.execution_timeout_seconds <= 0:
            raise ValueError("execution_timeout_seconds must be positive")

    def validate_config(self, config: dict[str, object]) -> list[str]:
        """Return a list of problems, empty when the configuration is usable."""
        return []


@dataclass
class AdapterResult:
    """Outcome of one adapter execution. A failure is never a clean result."""

    status: ToolRunStatus
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    raw_artifacts: dict[str, Path] = field(default_factory=dict)
    message: str = ""
    error_code: str | None = None
    stderr_excerpt: str = ""
    #: Sanitized argv, recorded so a run can be reproduced and audited.
    command: list[str] = field(default_factory=list)
    #: Files the adapter declined to analyze, and why. Reported, never hidden:
    #: a scan that silently skipped half a repository is misleading.
    skipped_files: list[str] = field(default_factory=list)
    skipped_reasons: dict[str, str] = field(default_factory=dict)

    @classmethod
    def not_run(cls, message: str) -> AdapterResult:
        """The engine was absent or the target was unsupported. Produces no findings."""
        return cls(status=ToolRunStatus.NOT_RUN, message=message)

    @classmethod
    def error(cls, error_code: str, message: str, stderr: str = "") -> AdapterResult:
        return cls(
            status=ToolRunStatus.ERROR,
            message=message,
            error_code=error_code,
            stderr_excerpt=stderr,
        )

    @classmethod
    def cancelled(cls, message: str = "cancelled by user") -> AdapterResult:
        return cls(status=ToolRunStatus.CANCELLED, message=message)

    @classmethod
    def timeout(cls, message: str = "engine exceeded its deadline") -> AdapterResult:
        return cls(status=ToolRunStatus.TIMEOUT, message=message)

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)


class Adapter(ABC):
    """Base class for every engine integration.

    Adapters are constructed with no arguments; the descriptor comes from
    :meth:`describe`. That keeps the registry able to enumerate and instantiate
    adapters without knowing anything engine-specific.
    """

    def __init__(self, descriptor: AdapterDescriptor | None = None) -> None:
        self.descriptor = descriptor if descriptor is not None else self.describe()

    @staticmethod
    @abstractmethod
    def describe() -> AdapterDescriptor:
        """Declare the adapter without constructing it or touching the engine.

        Kept separate from ``__init__`` so the registry can list adapters cheaply
        and an availability check can never be smuggled into registration.
        """

    @abstractmethod
    def check_availability(self) -> Availability:
        """Report whether the engine can run. Must not execute a scan."""

    @abstractmethod
    def execute(self, request: object) -> AdapterResult:
        """Run the engine and return a normalized result."""

    @abstractmethod
    def parse(self, payload: object) -> list[Finding]:
        """Normalize engine output into findings, preserving source locations."""

    def validate_config_strict(self, config: dict[str, object]) -> None:
        """Raise :class:`AdapterConfigError` if the configuration is unusable."""
        problems = self.descriptor.validate_config(config)
        if problems:
            raise AdapterConfigError("; ".join(problems))
