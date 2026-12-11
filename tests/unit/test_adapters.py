"""Adapter interface and registry tests (ARCHITECTURE.md section 4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterConfigError,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.adapters.registry import AdapterRegistry, UnknownAdapterError
from securion.models import Evidence, Finding, ToolRunStatus


@dataclass
class StubAdapter(Adapter):
    """A minimal adapter used to exercise the contract."""

    descriptor: AdapterDescriptor = field(default_factory=lambda: descriptor())
    available: bool = True
    reason: str = ""
    findings: list[Finding] = field(default_factory=list)
    executed: bool = False
    strict_error: str = ""

    def check_availability(self) -> Availability:
        if self.available:
            return Availability.available(found_at="/usr/bin/stub", version="1.0.0")
        return Availability.unavailable(self.reason or "engine not installed")

    def execute(self, request: object) -> AdapterResult:
        self.executed = True
        return AdapterResult(
            status=ToolRunStatus.SUCCESS if self.available else ToolRunStatus.NOT_RUN,
            findings=list(self.findings),
            evidence=[],
            raw_artifacts={},
            message="stub run",
        )

    def parse(self, payload: object) -> list[Finding]:
        return list(self.findings)

    def validate_config_strict(self, config: dict[str, object]) -> None:
        if self.strict_error:
            raise AdapterConfigError(self.strict_error)

    @staticmethod
    def describe() -> AdapterDescriptor:
        return descriptor()


def descriptor(**overrides: object) -> AdapterDescriptor:
    base: dict[str, object] = {
        "adapter_id": "stub",
        "display_name": "Stub Engine",
        "version": "1.0.0",
        "capabilities": frozenset({AdapterCapability.SAST}),
        "target_types": frozenset({"codebase"}),
        "requires_network": False,
        "active": False,
        "executable_names": ("stub",),
    }
    base.update(overrides)
    return AdapterDescriptor(**base)  # type: ignore[arg-type]


class TestDescriptor:
    def test_declares_network_and_activity_classification(self) -> None:
        d = descriptor()
        assert d.requires_network is False
        assert d.active is False

    def test_rejects_empty_adapter_id(self) -> None:
        with pytest.raises(ValueError):
            descriptor(adapter_id="")

    def test_rejects_no_capabilities(self) -> None:
        with pytest.raises(ValueError, match="capabilit"):
            descriptor(capabilities=frozenset())

    def test_rejects_no_target_types(self) -> None:
        with pytest.raises(ValueError, match="target type"):
            descriptor(target_types=frozenset())

    def test_network_capable_adapter_must_declare_it(self) -> None:
        """A network adapter mislabelled as local would bypass the scope gate."""
        with pytest.raises(ValueError, match="network"):
            descriptor(capabilities=frozenset({AdapterCapability.WEB_DAST}), requires_network=False)

    def test_active_adapter_must_require_network(self) -> None:
        """A local adapter marked `active` is a classification error."""
        with pytest.raises(ValueError, match="active"):
            descriptor(capabilities=frozenset({AdapterCapability.SAST}), active=True)

    def test_network_capability_requires_network_flag(self) -> None:
        with pytest.raises(ValueError, match="network"):
            descriptor(
                capabilities=frozenset({AdapterCapability.WEB_PASSIVE}), requires_network=False
            )

    def test_validate_config_default_is_accepting(self) -> None:
        assert descriptor().validate_config({}) == []

    def test_descriptor_is_frozen(self) -> None:
        """Mutating a descriptor must fail: it is a declaration, not state."""
        from dataclasses import FrozenInstanceError

        with pytest.raises(FrozenInstanceError):
            descriptor().adapter_id = "other"  # type: ignore[misc]


class TestAvailability:
    def test_available_carries_location_and_version(self) -> None:
        a = Availability.available(found_at="/usr/bin/stub", version="1.0.0")
        assert a.is_available is True
        assert a.found_at == "/usr/bin/stub"
        assert a.version == "1.0.0"

    def test_unavailable_carries_a_reason(self) -> None:
        a = Availability.unavailable("not installed")
        assert a.is_available is False
        assert a.reason == "not installed"

    def test_unavailable_has_no_version(self) -> None:
        assert Availability.unavailable("missing").version is None

    def test_available_reports_no_reason(self) -> None:
        assert Availability.available(found_at="x").reason == ""


class TestAdapterContract:
    def test_adapter_cannot_be_instantiated_without_required_methods(self) -> None:
        with pytest.raises(TypeError):
            Adapter()  # type: ignore[abstract]

    def test_concrete_adapter_satisfies_the_interface(self) -> None:
        adapter = StubAdapter()
        assert adapter.check_availability().is_available is True
        assert adapter.execute(object()).status is ToolRunStatus.SUCCESS

    def test_unavailable_adapter_reports_not_run_not_pass(self) -> None:
        """An engine that is absent must never produce a passing result."""
        adapter = StubAdapter(available=False, reason="not installed")
        result = adapter.execute(object())
        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []

    def test_availability_check_does_not_execute_the_engine(self) -> None:
        adapter = StubAdapter()
        adapter.check_availability()
        assert adapter.executed is False

    def test_validate_config_reports_problems(self) -> None:
        """An adapter that declares a bad setting reports it rather than silently ignoring it."""
        adapter = StubAdapter(strict_error="executable path does not exist")
        with pytest.raises(AdapterConfigError, match="does not exist"):
            adapter.validate_config_strict({"executable": "/nope"})

    def test_validate_config_accepts_empty(self) -> None:
        StubAdapter().validate_config_strict({})


class TestRegistry:
    def test_register_and_get(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        assert registry.get("stub") is not None

    def test_get_unknown_raises(self) -> None:
        with pytest.raises(UnknownAdapterError, match="nope"):
            AdapterRegistry().get("nope")

    def test_duplicate_registration_rejected(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        with pytest.raises(ValueError, match="already registered"):
            registry.register(StubAdapter)

    def test_lists_declared_ids(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        assert "stub" in registry.ids()

    def test_select_for_target_type(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        assert len(registry.for_target_type("codebase")) == 1
        assert registry.for_target_type("android_apk") == []

    def test_instantiate_builds_an_adapter(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        adapter = registry.instantiate("stub")
        assert isinstance(adapter, StubAdapter)

    def test_availability_report_lists_every_adapter(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        report = registry.availability_report()
        assert "stub" in report
        assert report["stub"].is_available is True

    def test_availability_report_does_not_execute_engines(self) -> None:
        registry = AdapterRegistry()
        registry.register(StubAdapter)
        registry.availability_report()
        adapter = registry.instantiate("stub")
        assert adapter.executed is False

    def test_empty_registry_reports_nothing(self) -> None:
        assert AdapterRegistry().availability_report() == {}


class TestAdapterResult:
    def test_not_run_result_carries_no_findings(self) -> None:
        result = AdapterResult.not_run("engine missing")
        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []
        assert "engine missing" in result.message

    def test_error_result_carries_an_error_code(self) -> None:
        result = AdapterResult.error("SEMGREP_FAILED", "exit status 2")
        assert result.status is ToolRunStatus.ERROR
        assert result.error_code == "SEMGREP_FAILED"

    def test_success_result_exposes_findings_and_evidence(self) -> None:
        finding = Finding(title="x", category="c", asset_id="a")
        evidence = Evidence(kind="tool_excerpt", summary="s")  # type: ignore[arg-type]
        result = AdapterResult(
            status=ToolRunStatus.SUCCESS, findings=[finding], evidence=[evidence]
        )
        assert result.has_findings is True
        assert len(result.evidence) == 1

    def test_terminal_text_is_ascii_safe(self) -> None:
        for result in (
            AdapterResult.not_run("engine missing"),
            AdapterResult.error("X", "boom"),
        ):
            assert all(ord(c) < 128 for c in result.message)

    def test_raw_artifacts_map_names_to_paths(self) -> None:
        result = AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=[],
            evidence=[],
            raw_artifacts={"json": Path("raw/report.json")},
        )
        assert result.raw_artifacts["json"] == Path("raw/report.json")
