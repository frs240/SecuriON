"""Orchestrator tests (ARCHITECTURE.md section 4, IMPLEMENTATION_PLAN Phase 2).

Design note on runtime: Semgrep startup costs seconds on a cold machine, so this
file runs the real engine **exactly twice** (``TestRealSemgrepEndToEnd``) and
drives every other orchestration path with deterministic stub adapters. That keeps
the pipeline properties — failure is never a pass, partial results are preserved,
raw output is traceable — under test without paying the engine cost per case.
"""

from __future__ import annotations

import json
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
from securion.adapters.semgrep import DEFAULT_RULE_PACK
from securion.core.orchestrator import Orchestrator
from securion.models import (
    CodeLocation,
    Finding,
    ScanStatus,
    Severity,
    ToolRunStatus,
)

_SEMGREP_AVAILABLE: bool | None = None


def _semgrep_available() -> bool:
    """Probe once per session: the probe spawns a full engine process."""
    global _SEMGREP_AVAILABLE
    if _SEMGREP_AVAILABLE is None:
        from securion.adapters.semgrep import SemgrepAdapter

        _SEMGREP_AVAILABLE = SemgrepAdapter().check_availability().is_available
    return _SEMGREP_AVAILABLE


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
#: The pack the adapter ships, so a test cannot point at a removed path.
RULE_PACK = DEFAULT_RULE_PACK
SEMGREP_RECORDING = FIXTURES / "semgrep" / "secution_rule_pack_output.json"

FAKE_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


# -- stub adapters -----------------------------------------------------------


class _StubAdapter(Adapter):
    """Deterministic adapter: yields a preset finding and a chosen status."""

    adapter_id = "stub"
    display = "Stub engine"
    status = ToolRunStatus.SUCCESS
    raises = False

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
        if self.raises:
            raise RuntimeError("engine exploded")
        finding = Finding(
            title="Stub finding",
            category="injection",
            asset_id="src/app.py",
            code_location=CodeLocation(file_path="src/app.py", start_line=4),
            severity=Severity.HIGH,
        )
        return AdapterResult(
            status=self.status,
            findings=[finding] if self.status is ToolRunStatus.SUCCESS else [],
            evidence=[],
            command=["stub-engine", "--scan"],
        )

    def parse(self, payload: object) -> list[Finding]:
        return []


class _FailingAdapter(_StubAdapter):
    adapter_id = "explodes"
    display = "Exploding engine"
    raises = True


class _UnavailableAdapter(_StubAdapter):
    adapter_id = "missing-engine"
    display = "Missing engine"

    def check_availability(self) -> Availability:
        return Availability.unavailable("engine not installed")


class _PartialAdapter(_StubAdapter):
    adapter_id = "partial-engine"
    display = "Partial engine"


class _CleanAdapter(_StubAdapter):
    adapter_id = "clean"
    display = "Clean engine"

    def execute(self, request: object) -> AdapterResult:
        return AdapterResult(status=ToolRunStatus.SUCCESS, findings=[], evidence=[])


def stub_registry(*classes: type[Adapter]) -> AdapterRegistry:
    registry = AdapterRegistry()
    for adapter_class in classes:
        registry.register(adapter_class)
    return registry


def make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


# -- planning ----------------------------------------------------------------


class TestPlanning:
    def test_selected_and_skipped_are_both_reported(self) -> None:
        plan = Orchestrator(registry=stub_registry(_StubAdapter, _UnavailableAdapter)).plan(
            "codebase"
        )
        assert plan.selected == ["stub"]
        assert "missing-engine" in plan.skipped
        assert "not installed" in plan.skipped["missing-engine"]

    def test_capability_filter(self) -> None:
        plan = Orchestrator().plan("codebase", required_capabilities={"secrets"})
        assert "securion-secrets" in plan.selected
        assert "semgrep" not in plan.selected

    def test_unknown_adapter_id_is_skipped_with_a_reason(self) -> None:
        plan = Orchestrator().plan("codebase", adapter_ids=["nope"])
        assert plan.selected == []
        assert "nope" in plan.skipped

    def test_target_type_filter_excludes_unsupported_adapters(self) -> None:
        assert "pip-audit" not in Orchestrator().plan("android_apk").selected

    def test_default_registry_contains_the_shipped_adapters(self) -> None:
        assert {"semgrep", "securion-secrets", "pip-audit"} <= set(Orchestrator().registry.ids())


# -- execution shapes --------------------------------------------------------


class TestExecutionRecord:
    def test_records_one_tool_run_per_adapter(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter, _PartialAdapter)).run_code_scan(
            path=root
        )
        assert {run.adapter_id for run in result.tool_runs} == {"stub", "partial-engine"}

    def test_records_the_engine_version(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter)).run_code_scan(path=root)
        assert result.scan.tool_versions["stub"] == "9.9"

    def test_findings_are_linked_to_the_scan(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter)).run_code_scan(path=root)
        assert result.findings
        assert all(f.scan_id == result.scan.scan_id for f in result.findings)

    def test_environment_is_recorded_for_reproducibility(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter)).run_code_scan(path=root)
        assert result.scan.environment.get("python")
        assert result.scan.environment.get("os")

    def test_summary_matches_the_findings(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter)).run_code_scan(path=root)
        assert result.scan.summary["total"] == len(result.findings)

    def test_command_metadata_is_sanitized(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter)).run_code_scan(path=root)
        run = next(r for r in result.tool_runs if r.adapter_id == "stub")
        assert run.command_metadata == ["stub-engine", "--scan"]


class TestFailureIsNeverAPass:
    def test_adapter_exception_becomes_an_error_run(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_FailingAdapter)).run_code_scan(path=root)

        run = next(r for r in result.tool_runs if r.adapter_id == "explodes")
        assert run.status is ToolRunStatus.ERROR
        assert "exploded" in (run.error_summary or "")
        assert result.findings == []

    def test_error_is_recorded_in_limitations(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_FailingAdapter)).run_code_scan(path=root)
        assert any("explodes" in limit for limit in result.scan.limitations)

    def test_partial_status_when_one_engine_fails(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_StubAdapter, _FailingAdapter)).run_code_scan(
            path=root
        )

        assert result.scan.status is ScanStatus.PARTIAL
        # The working engine's findings survive the other engine's crash.
        assert result.findings

    def test_unavailable_engine_is_not_run_not_error(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_UnavailableAdapter)).run_code_scan(path=root)
        run = next(r for r in result.tool_runs if r.adapter_id == "missing-engine")
        assert run.status is ToolRunStatus.NOT_RUN

    def test_scan_with_no_runnable_adapter_is_failed_not_completed(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_UnavailableAdapter)).run_code_scan(path=root)

        assert result.scan.status is ScanStatus.FAILED
        assert result.findings == []
        assert any("No engine ran" in limit for limit in result.scan.limitations)

    def test_clean_result_is_completed_not_failed(self, tmp_path: Path) -> None:
        """A scan that found nothing ran successfully. The report carries the
        disclaimer separately; the status must not imply failure."""
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        result = Orchestrator(registry=stub_registry(_CleanAdapter)).run_code_scan(path=root)
        assert result.scan.status is ScanStatus.COMPLETED
        assert result.findings == []


class TestCancellation:
    def test_cancel_before_run_marks_adapters_cancelled(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"src/app.py": "x = 1\n"})
        orchestrator = Orchestrator(registry=stub_registry(_StubAdapter))
        orchestrator.cancel()
        result = orchestrator.run_code_scan(path=root)

        assert result.scan.status is ScanStatus.CANCELLED
        assert all(run.status is ToolRunStatus.CANCELLED for run in result.tool_runs)
        assert result.findings == []


# -- secrets adapter through the pipeline (pure Python, no subprocess) -------


class TestSecretsThroughThePipeline:
    def test_finds_a_committed_credential(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = Orchestrator().run_code_scan(path=root, adapter_ids=["securion-secrets"])

        assert any(f.category == "secrets" for f in result.findings)
        assert all(e.sensitive for e in result.evidence)

    def test_secret_value_is_absent_from_every_persisted_field(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = Orchestrator().run_code_scan(path=root, adapter_ids=["securion-secrets"])

        blob = " ".join(
            [
                *(
                    f"{f.title} {f.description} {f.impact} {f.recommendation}"
                    for f in result.findings
                ),
                *(e.summary for e in result.evidence),
                *(f"{r.error_summary} {' '.join(r.command_metadata)}" for r in result.tool_runs),
                *result.scan.limitations,
            ]
        )
        assert FAKE_SECRET not in blob

    def test_clean_project_yields_no_secret_findings(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": "import os\nTOKEN = os.environ['TOKEN']\n"})
        result = Orchestrator().run_code_scan(path=root, adapter_ids=["securion-secrets"])
        assert result.findings == []
        assert result.scan.status is ScanStatus.COMPLETED

    def test_scan_is_persisted_and_reloadable(self, tmp_path: Path) -> None:
        from securion.services.reports import ScanRepository, load, open_database

        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = Orchestrator().run_code_scan(path=root, adapter_ids=["securion-secrets"])

        data_dir = tmp_path / "data"
        db = open_database(data_dir)
        try:
            Orchestrator.persist(result, ScanRepository(db))
        finally:
            db.close()

        reloaded = load(data_dir, result.scan.scan_id)
        assert reloaded is not None
        assert len(reloaded.findings) == len(result.findings)
        assert len(reloaded.tool_runs) == len(result.tool_runs)
        assert all(f.code_location is not None for f in reloaded.findings)
        assert all(f.code_location.start_line is not None for f in reloaded.findings)


# -- pip-audit consent gate through the pipeline (no network) ----------------


class TestAdvisoryConsentThroughThePipeline:
    def test_dependency_check_is_not_run_without_consent(self, tmp_path: Path) -> None:
        """The gate, not the environment.

        `plan()` skips an adapter whose engine is absent, so on a machine without
        pip-audit the recorded reason is the availability one and consent is never
        reached. Asserting "consent" unconditionally therefore passed on the machine
        that had pip-audit installed and failed in CI, which is a test that measured
        the environment rather than the behaviour. Both outcomes are a refusal to run;
        which reason is recorded depends on what is installed, and the consent message
        itself is asserted directly in the adapter's own tests.
        """
        root = make_project(tmp_path, {"requirements.txt": "Django==2.2.0\n"})
        result = Orchestrator().run_code_scan(path=root, adapter_ids=["pip-audit"])

        run = next(r for r in result.tool_runs if r.adapter_id == "pip-audit")
        summary = (run.error_summary or "").lower()

        assert run.status is ToolRunStatus.NOT_RUN, "an advisory lookup must never run silently"
        assert "consent" in summary or "not found" in summary, summary
        assert result.findings == [], "nothing may be reported without consent"


# -- the real engine, run twice ---------------------------------------------


@pytest.mark.engine
class TestRealSemgrepEndToEnd:
    """The only tests that execute the real engine."""

    @pytest.fixture(autouse=True)
    def available(self) -> None:
        """Skip the whole class when the engine is absent, without probing twice."""
        if not _semgrep_available():
            pytest.skip("semgrep is not installed in this environment")

    def test_end_to_end_scan_of_a_vulnerable_project(self, available: None, tmp_path: Path) -> None:
        source = (FIXTURES / "codebase" / "vulnerable.py").read_text(encoding="utf-8")
        root = make_project(tmp_path, {"src/app.py": source})
        raw = tmp_path / "raw"

        result = Orchestrator().run_code_scan(
            path=root, rule_pack=RULE_PACK, adapter_ids=["semgrep"], raw_root=raw
        )

        assert len(result.findings) >= 3
        for finding in result.findings:
            assert finding.code_location is not None
            assert finding.code_location.start_line is not None
            assert finding.code_location.file_path == "src/app.py"
        assert result.scan.status is ScanStatus.COMPLETED

        run = next(r for r in result.tool_runs if r.adapter_id == "semgrep")
        assert run.status is ToolRunStatus.SUCCESS
        assert run.tool_version and run.tool_version != "unknown"

        assert "json" in result.artifacts
        artifact = result.artifacts["json"]
        assert artifact.exists()
        assert artifact.resolve().is_relative_to(raw.resolve())
        recorded = json.loads(artifact.read_text(encoding="utf-8"))
        assert recorded["version"]
        assert len(recorded["results"]) >= 3

    def test_the_fixed_counterpart_is_clean(self, available: None, tmp_path: Path) -> None:
        source = (FIXTURES / "codebase" / "fixed.py").read_text(encoding="utf-8")
        root = make_project(tmp_path, {"src/app.py": source})
        result = Orchestrator().run_code_scan(
            path=root, rule_pack=RULE_PACK, adapter_ids=["semgrep"]
        )
        assert result.findings == []
        assert result.scan.status is ScanStatus.COMPLETED


class TestRecordedFixtureMatchesLiveSchema:
    def test_recorded_output_still_parses(self) -> None:
        """Guards the fixtures the adapter unit tests parse."""
        from securion.adapters.semgrep import SemgrepAdapter

        recorded = json.loads(SEMGREP_RECORDING.read_text(encoding="utf-8"))
        findings = SemgrepAdapter().parse(recorded)
        assert len(findings) == len(recorded["results"])
        assert all(f.code_location and f.code_location.start_line for f in findings)
