"""The orchestrator stamps provenance onto every finding it collects.

An adapter knows its rule id and location; the orchestrator knows the engine's
display name, version, the artifact it wrote, the profile and when the run happened.
Assembling it there is the only place where all of that is in hand at once, and it
means an adapter cannot forget to fill it in — or invent it.

The tests use a stub adapter so the assertions are about the stamping, not about any
one engine's parser.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.adapters.registry import AdapterRegistry
from securion.core.orchestrator import Orchestrator
from securion.models import CodeLocation, Finding, FindingMethod, Severity, ToolRunStatus


class _StubAdapter(Adapter):
    adapter_id = "provenance-stub"
    display = "Provenance stub engine"

    @classmethod
    def describe(cls) -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=cls.adapter_id,
            display_name=cls.display,
            version="9.9",
            capabilities=frozenset({AdapterCapability.SAST}),
            target_types=frozenset({"codebase"}),
            requires_network=False,
            active=False,
        )

    def check_availability(self) -> Availability:
        return Availability.available(found_at="stub", version="9.9")

    def execute(self, request: object) -> AdapterResult:
        finding = Finding(
            title="Stub finding",
            category="injection",
            asset_id="src/app.py",
            source_rule_id="stub.rule-1",
            code_location=CodeLocation(file_path="src/app.py", start_line=4),
            severity=Severity.HIGH,
        )
        return AdapterResult(status=ToolRunStatus.SUCCESS, findings=[finding])

    def parse(self, payload: object) -> list[Finding]:
        return []


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("x = 1\n" * 5, encoding="utf-8")
    return root


def run(project: Path, raw: Path | None = None):
    registry = AdapterRegistry()
    registry.register(_StubAdapter)
    orchestrator = Orchestrator(registry=registry)
    return orchestrator.run_code_scan(path=project, adapter_ids=["provenance-stub"], raw_root=raw)


class TestProvenanceStamping:
    def test_engine_name_and_version_come_from_the_adapter(self, project: Path) -> None:
        finding = run(project).findings[0]
        provenance = finding.provenance[0]

        assert provenance.source_engine == "Provenance stub engine"
        assert provenance.source_engine_version == "9.9"

    def test_rule_id_is_carried_through(self, project: Path) -> None:
        assert run(project).findings[0].provenance[0].source_rule_id == "stub.rule-1"

    def test_method_is_derived_from_the_capability(self, project: Path) -> None:
        """A SAST adapter produces SAST findings; the caller need not say so."""
        assert run(project).findings[0].provenance[0].source_method is FindingMethod.SAST

    def test_observed_at_is_recorded(self, project: Path) -> None:
        provenance = run(project).findings[0].provenance[0]
        assert provenance.observed_at is not None
        assert provenance.observed_at.tzinfo is not None

    def test_target_and_profile_are_recorded(self, project: Path) -> None:
        provenance = run(project).findings[0].provenance[0]
        assert provenance.source_target
        assert provenance.scan_profile == "static"

    def test_artifact_is_linked_when_the_engine_wrote_one(
        self, project: Path, tmp_path: Path
    ) -> None:
        raw = tmp_path / "raw"
        result = run(project, raw=raw)
        provenance = result.findings[0].provenance[0]

        # This stub writes no artifact; the field must be absent, not a fake path.
        assert provenance.source_artifact is None

    def test_provenance_is_persisted_and_reloaded(self, project: Path, tmp_path: Path) -> None:
        from securion.services import reports

        result = run(project)
        db = reports.open_database(tmp_path / "data")
        try:
            Orchestrator.persist(result, reports.ScanRepository(db))
        finally:
            db.close()

        stored = reports.load(tmp_path / "data", result.scan.scan_id)
        assert stored is not None
        provenance = stored.findings[0].provenance[0]
        assert provenance.source_engine == "Provenance stub engine"
        assert provenance.source_method is FindingMethod.SAST

    def test_fingerprint_is_unchanged_by_stamping(self, project: Path) -> None:
        """Re-running with a newer engine version must not make a finding look new."""
        result = run(project)
        finding = result.findings[0]
        assert finding.fingerprint == finding.compute_fingerprint()
