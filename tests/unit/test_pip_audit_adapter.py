"""SCA adapter tests (SECURITY_TEST_MATRIX.md 5.3, ADR-004).

pip-audit queries an advisory service. That is network egress, so the adapter is
`requires_network=True` and refuses to run until the caller opts in explicitly and
is told what leaves the machine.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from securion.adapters.base import AdapterCapability
from securion.adapters.pip_audit import PipAuditAdapter, ScaRequest
from securion.core.subprocess import SafeRunner
from securion.models import Severity, ToolRunStatus, ValidationStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RECORDED = FIXTURES / "pip_audit" / "real_output.json"

VULNERABLE_REQUIREMENTS = "Django==2.2.0\nrequests==2.19.0\n"
CLEAN_REQUIREMENTS = "requests==2.32.3\n"


@pytest.fixture
def adapter() -> PipAuditAdapter:
    return PipAuditAdapter()


@pytest.fixture
def recorded() -> dict:
    return json.loads(RECORDED.read_text(encoding="utf-8"))


def make_project(tmp_path: Path, requirements: str, name: str = "requirements.txt") -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / name).write_text(requirements, encoding="utf-8")
    return root


class TestDescriptor:
    def test_declares_sca_capability(self, adapter: PipAuditAdapter) -> None:
        assert AdapterCapability.SCA in adapter.describe().capabilities

    def test_declares_network_because_it_queries_an_advisory_service(
        self, adapter: PipAuditAdapter
    ) -> None:
        """Not a target-facing capability, but it is egress and must be declared."""
        d = adapter.describe()
        assert d.requires_network is True
        assert d.active is False

    def test_is_not_classified_as_target_network_capable(self, adapter: PipAuditAdapter) -> None:
        from securion.adapters.base import NETWORK_CAPABILITIES

        assert not (adapter.describe().capabilities & NETWORK_CAPABILITIES)

    def test_describe_does_not_run_the_engine(self, adapter: PipAuditAdapter) -> None:
        adapter.describe()
        assert adapter.runner.calls == 0


class TestConsentGate:
    """The central control: no advisory lookup without an explicit opt-in."""

    def test_refuses_without_opt_in(self, adapter: PipAuditAdapter, tmp_path: Path) -> None:
        root = make_project(tmp_path, VULNERABLE_REQUIREMENTS)
        result = adapter.execute(ScaRequest(path=root))

        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []
        assert "consent" in result.message.lower() or "opt" in result.message.lower()

    def test_refusal_names_the_service_that_would_be_contacted(
        self, adapter: PipAuditAdapter, tmp_path: Path
    ) -> None:
        root = make_project(tmp_path, VULNERABLE_REQUIREMENTS)
        result = adapter.execute(ScaRequest(path=root))
        assert "osv" in result.message.lower() or "pypi" in result.message.lower()

    def test_refusal_discloses_what_would_be_sent(
        self, adapter: PipAuditAdapter, tmp_path: Path
    ) -> None:
        root = make_project(tmp_path, VULNERABLE_REQUIREMENTS)
        result = adapter.execute(ScaRequest(path=root))
        assert "package name" in result.message.lower() or "version" in result.message.lower()

    def test_refusal_makes_no_subprocess_call(
        self, adapter: PipAuditAdapter, tmp_path: Path
    ) -> None:
        """Refusing must happen before anything is launched."""
        root = make_project(tmp_path, VULNERABLE_REQUIREMENTS)
        adapter.execute(ScaRequest(path=root))
        assert adapter.runner.calls == 0

    def test_opt_in_allows_execution(self, adapter: PipAuditAdapter, tmp_path: Path) -> None:
        root = make_project(tmp_path, CLEAN_REQUIREMENTS)
        result = adapter.execute(ScaRequest(path=root, allow_advisory_network=True))
        # Either it ran, or the engine/advisory service was unreachable; both are
        # honest. What it must not be is a silent NOT_RUN for lack of consent.
        assert result.status is not ToolRunStatus.NOT_RUN or "consent" not in result.message.lower()


class TestParsing:
    def test_one_finding_per_unique_advisory(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        """pip-audit lists one advisory once per affected range, so the raw count
        over-reports. Findings must be deduped by (package, advisory id)."""
        raw = sum(len(dep["vulns"]) for dep in recorded["dependencies"])
        unique = len(
            {(dep["name"], v["id"]) for dep in recorded["dependencies"] for v in dep["vulns"]}
        )
        findings = adapter.parse(recorded)

        assert raw > unique, "fixture should exercise the duplicate case"
        assert len(findings) == unique
        assert len(findings) > 2

    def test_finding_names_the_package_and_version(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        assert "django" in finding.title.lower()
        assert "2.2" in finding.title

    def test_severity_is_unknown_not_invented(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        """pip-audit reports no severity. Guessing one would be fabrication."""
        for finding in adapter.parse(recorded):
            assert finding.severity is Severity.UNKNOWN

    def test_advisory_id_becomes_the_rule_id(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        assert finding.source_rule_id and finding.source_rule_id.startswith("PYSEC-")

    def test_aliases_are_preserved_as_references(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        blob = json.dumps(finding.references)
        assert "CVE-2019-14234" in blob

    def test_fix_versions_land_in_the_recommendation(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        assert finding.recommendation
        assert any(v in finding.recommendation for v in ("1.11.23", "2.1.11", "2.2.4"))

    def test_recommendation_never_says_it_upgraded_anything(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        for finding in adapter.parse(recorded):
            assert "upgraded" not in finding.recommendation.lower()

    def test_validation_status_is_confirmed_for_a_known_advisory(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        """A matched advisory against an exact installed version is evidence-backed."""
        assert adapter.parse(recorded)[0].validation_status is ValidationStatus.CONFIRMED

    def test_category_is_dependency(self, adapter: PipAuditAdapter, recorded: dict) -> None:
        assert adapter.parse(recorded)[0].category == "dependency"

    def test_fingerprint_is_deterministic(self, adapter: PipAuditAdapter, recorded: dict) -> None:
        assert [f.fingerprint for f in adapter.parse(recorded)] == [
            f.fingerprint for f in adapter.parse(recorded)
        ]

    def test_distinct_advisories_get_distinct_fingerprints(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        findings = adapter.parse(recorded)
        assert len({f.fingerprint for f in findings}) == len(findings)

    def test_clean_report_yields_no_findings(self, adapter: PipAuditAdapter) -> None:
        assert adapter.parse({"dependencies": [], "fixes": []}) == []

    def test_dependency_without_vulns_is_ignored(self, adapter: PipAuditAdapter) -> None:
        payload = {"dependencies": [{"name": "x", "version": "1.0", "vulns": []}]}
        assert adapter.parse(payload) == []

    def test_malformed_payload_raises(self, adapter: PipAuditAdapter) -> None:
        with pytest.raises((ValueError, KeyError)):
            adapter.parse({"not": "pip-audit output"})

    def test_code_location_is_absent_for_a_dependency_finding(
        self, adapter: PipAuditAdapter, recorded: dict
    ) -> None:
        """There is no source line for a vulnerable package. None must not be invented."""
        finding = adapter.parse(recorded)[0]
        assert finding.code_location is None
        assert finding.location_available is False


class TestManifestDiscovery:
    def test_finds_requirements_txt(self, adapter: PipAuditAdapter, tmp_path: Path) -> None:
        root = make_project(tmp_path, CLEAN_REQUIREMENTS)
        assert adapter.discover_manifests(root)

    def test_finds_requirements_with_suffix(self, adapter: PipAuditAdapter, tmp_path: Path) -> None:
        root = make_project(tmp_path, CLEAN_REQUIREMENTS, name="requirements-dev.txt")
        found = adapter.discover_manifests(root)
        assert any(p.name == "requirements-dev.txt" for p in found)

    def test_ignores_unrelated_files(self, adapter: PipAuditAdapter, tmp_path: Path) -> None:
        root = make_project(tmp_path, CLEAN_REQUIREMENTS)
        (root / "notes.txt").write_text("hello\n", encoding="utf-8")
        assert all(p.name.startswith("requirements") for p in adapter.discover_manifests(root))

    def test_no_manifest_yields_not_run(self, adapter: PipAuditAdapter, tmp_path: Path) -> None:
        root = tmp_path / "empty"
        root.mkdir()
        result = adapter.execute(ScaRequest(path=root, allow_advisory_network=True))
        assert result.status is ToolRunStatus.NOT_RUN
        assert "manifest" in result.message.lower()

    def test_missing_path_yields_not_run(self, adapter: PipAuditAdapter) -> None:
        result = adapter.execute(
            ScaRequest(path=Path("/definitely/not/here"), allow_advisory_network=True)
        )
        assert result.status is ToolRunStatus.NOT_RUN


@pytest.mark.engine
class TestExecution:
    def test_unavailable_engine_yields_not_run(self, tmp_path: Path) -> None:
        adapter = PipAuditAdapter(runner=SafeRunner(), executable="definitely-not-pip-audit-xyz")
        root = make_project(tmp_path, CLEAN_REQUIREMENTS)
        result = adapter.execute(ScaRequest(path=root, allow_advisory_network=True))
        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []

    def test_reports_version(self) -> None:
        availability = PipAuditAdapter().check_availability()
        if availability.is_available:
            assert availability.version

    def test_command_records_that_no_autofix_was_requested(self, tmp_path: Path) -> None:
        """SecuriON never upgrades dependencies: verification is the owner's call."""
        adapter = PipAuditAdapter()
        root = make_project(tmp_path, CLEAN_REQUIREMENTS)
        result = adapter.execute(
            ScaRequest(path=root, allow_advisory_network=True, raw_dir=tmp_path / "raw")
        )
        if result.command:
            assert "--fix" not in result.command

    def test_writes_raw_output_when_asked(self, tmp_path: Path) -> None:
        adapter = PipAuditAdapter()
        if not adapter.check_availability().is_available:
            pytest.skip("pip-audit not installed")
        root = make_project(tmp_path, CLEAN_REQUIREMENTS)
        result = adapter.execute(
            ScaRequest(path=root, allow_advisory_network=True, raw_dir=tmp_path / "raw")
        )
        if result.status is ToolRunStatus.SUCCESS:
            assert "json" in result.raw_artifacts
            assert result.raw_artifacts["json"].exists()


class TestAvailabilityInThisEnvironment:
    def test_availability_is_a_typed_object(self, adapter: PipAuditAdapter) -> None:
        from securion.adapters.base import Availability

        assert isinstance(adapter.check_availability(), Availability)

    def test_availability_check_does_not_query_the_advisory_service(
        self, adapter: PipAuditAdapter
    ) -> None:
        adapter.check_availability()
        assert adapter.runner.calls <= 1  # only `--version`
        assert adapter.runner.calls <= 1
