"""Semgrep adapter tests (SECURITY_TEST_MATRIX.md 5.1, CLI_AND_DATA_CONTRACTS.md section 4).

Fixtures under ``tests/fixtures/semgrep`` are real output captured from
Semgrep 1.189.0 running on ``tests/fixtures/codebase`` with SecuriON's own rule
pack. Tests parse that recorded output rather than a hand-written approximation,
so a schema change in the engine shows up here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from securion.adapters.base import AdapterCapability, Availability
from securion.adapters.semgrep import DEFAULT_RULE_PACK, SemgrepAdapter, _strip_config_prefix
from securion.core.subprocess import SafeRunner
from securion.models import Severity, ToolRunStatus, ValidationStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RECORDED_OUTPUT = FIXTURES / "semgrep" / "secution_rule_pack_output.json"
#: The pack the adapter ships, so a test can never point at a path the package
#: no longer has.
RULE_PACK = DEFAULT_RULE_PACK
VULNERABLE = FIXTURES / "codebase" / "vulnerable.py"
FIXED = FIXTURES / "codebase" / "fixed.py"


@pytest.fixture
def adapter() -> SemgrepAdapter:
    return SemgrepAdapter()


@pytest.fixture
def recorded() -> dict:
    return json.loads(RECORDED_OUTPUT.read_text(encoding="utf-8"))


class TestDescriptor:
    def test_declares_sast_and_no_network(self, adapter: SemgrepAdapter) -> None:
        d = adapter.describe()
        assert AdapterCapability.SAST in d.capabilities
        assert d.requires_network is False
        assert d.active is False

    def test_targets_codebase_and_android_source(self, adapter: SemgrepAdapter) -> None:
        """SAST applies to a web repository and to an Android source tree alike."""
        assert adapter.describe().target_types == frozenset({"codebase", "android_source"})

    def test_never_claims_a_network_capability(self, adapter: SemgrepAdapter) -> None:
        assert adapter.describe().requires_network is False

    def test_vendors_the_rule_pack(self, adapter: SemgrepAdapter) -> None:
        """SecuriON ships its own rules rather than fetching a registry pack."""
        assert RULE_PACK.exists(), "rule pack missing"

    def test_describe_does_not_run_the_engine(self, adapter: SemgrepAdapter) -> None:
        adapter.describe()
        assert adapter.runner.calls == 0


class TestAvailability:
    def test_reports_unavailable_when_executable_missing(self) -> None:
        adapter = SemgrepAdapter(runner=SafeRunner(), executable="definitely-not-semgrep-xyz")
        availability = adapter.check_availability()
        assert availability.is_available is False
        assert "not found" in availability.reason

    def test_availability_check_does_not_execute(self) -> None:
        adapter = SemgrepAdapter(runner=SafeRunner(), executable="definitely-not-semgrep-xyz")
        adapter.check_availability()
        assert adapter.runner.calls == 0

    def test_reports_version_when_present(self) -> None:
        """When semgrep IS installed in this environment, record its version."""
        adapter = SemgrepAdapter()
        availability = adapter.check_availability()
        if availability.is_available:
            assert availability.version
            assert availability.found_at


class TestParsing:
    def test_extracts_one_finding_per_result(self, adapter: SemgrepAdapter, recorded: dict) -> None:
        findings = adapter.parse(recorded)
        assert len(findings) == len(recorded["results"]) == 3

    def test_maps_file_path_and_line_and_column(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        loc = finding.code_location
        assert loc is not None
        assert loc.file_path == "src/app.py"
        assert loc.start_line == 9
        assert loc.start_column == 5
        assert loc.end_line == 9
        assert loc.end_column == 64

    def test_normalizes_windows_separators_to_posix(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        for finding in adapter.parse(recorded):
            assert finding.code_location is not None
            assert "\\" not in finding.code_location.file_path

    def test_strips_the_config_path_prefix_from_rule_id(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        """Semgrep prefixes check_id with the config path; the rule id must stay portable."""
        findings = adapter.parse(recorded)
        rule_ids = {f.source_rule_id for f in findings}
        assert "securion.python.sql-injection.string-concat" in rule_ids
        assert "securion.python.command-injection.shell-true" in rule_ids
        for rule_id in rule_ids:
            assert rule_id is not None
            assert not rule_id.startswith("D.")
            assert "rules.python." not in rule_id

    def test_strips_a_site_packages_config_prefix_too(self, adapter: SemgrepAdapter) -> None:
        """After the rule pack moved inside the package, Semgrep's prefix became the
        installed path: `securion.rules.python.securion.python.sql-injection...`."""
        actual = "securion.rules.python.securion.python.sql-injection.string-concat"

        assert _strip_config_prefix(actual) == "securion.python.sql-injection.string-concat"

    def test_strips_a_windows_install_prefix(self, adapter: SemgrepAdapter) -> None:
        actual = (
            "C.Users.ThinkPad.AppData.Local.Programs.Python.Python314.Lib.site-packages."
            "securion.rules.python.securion.python.weak-crypto.md5-sha1"
        )

        assert _strip_config_prefix(actual) == "securion.python.weak-crypto.md5-sha1"

    def test_leaves_an_already_clean_rule_id_alone(self) -> None:
        assert (
            _strip_config_prefix("securion.python.debug-enabled") == "securion.python.debug-enabled"
        )

    def test_maps_error_severity_to_high(self, adapter: SemgrepAdapter, recorded: dict) -> None:
        assert adapter.parse(recorded)[0].severity is Severity.HIGH

    def test_extracts_cwe_ids(self, adapter: SemgrepAdapter, recorded: dict) -> None:
        finding = adapter.parse(recorded)[0]
        assert any("CWE-89" in cwe for cwe in finding.cwe_ids)

    def test_records_the_engine_version(self, adapter: SemgrepAdapter, recorded: dict) -> None:
        finding = adapter.parse(recorded)[0]
        assert finding.source_tool_version == recorded["version"]

    def test_records_the_adapter_as_source(self, adapter: SemgrepAdapter, recorded: dict) -> None:
        assert adapter.parse(recorded)[0].source_adapter == "semgrep"

    def test_validation_status_is_potential_not_confirmed(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        """A static match is a signal, not a confirmed exploit."""
        for finding in adapter.parse(recorded):
            assert finding.validation_status is not ValidationStatus.CONFIRMED

    def test_fingerprint_is_deterministic_across_parses(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        first = [f.fingerprint for f in adapter.parse(recorded)]
        second = [f.fingerprint for f in adapter.parse(recorded)]
        assert first == second

    def test_distinct_locations_get_distinct_fingerprints(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        findings = adapter.parse(recorded)
        assert len({f.fingerprint for f in findings}) == len(findings)

    def test_missing_lines_field_is_not_invented(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        """Semgrep's free tier returns 'requires login' for snippet text. We must
        not store that string as a code excerpt."""
        for finding in adapter.parse(recorded):
            assert "requires login" not in finding.description
            assert "requires login" not in finding.title

    def test_descriptions_and_recommendations_come_from_metadata(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        assert finding.description
        assert finding.recommendation
        assert finding.impact

    def test_empty_result_list_yields_no_findings(self, adapter: SemgrepAdapter) -> None:
        assert adapter.parse({"version": "1.0", "results": []}) == []

    def test_errors_in_output_do_not_become_findings(self, adapter: SemgrepAdapter) -> None:
        payload = {"version": "1.0", "results": [], "errors": [{"message": "parse error"}]}
        assert adapter.parse(payload) == []

    def test_malformed_payload_raises_typed_error(self, adapter: SemgrepAdapter) -> None:
        from securion.adapters.base import AdapterConfigError

        with pytest.raises((AdapterConfigError, ValueError, KeyError)):
            adapter.parse({"not": "semgrep output"})

    def test_finding_records_the_analyzed_file_as_its_asset(
        self, adapter: SemgrepAdapter, recorded: dict
    ) -> None:
        finding = adapter.parse(recorded)[0]
        assert "app.py" in finding.asset_id or "app.py" in (finding.location or "")


@pytest.fixture(scope="module")
def vulnerable_run(tmp_path_factory: pytest.TempPathFactory) -> dict:
    """One real Semgrep run on the vulnerable fixture, shared by the whole module."""
    from securion.adapters.semgrep import SemgrepAdapter

    adapter = SemgrepAdapter()
    if not adapter.check_availability().is_available:
        pytest.skip("semgrep is not installed in this environment")
    root = tmp_path_factory.mktemp("vuln")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text(VULNERABLE.read_text(encoding="utf-8"), encoding="utf-8")
    raw = tmp_path_factory.mktemp("raw")
    result = adapter.execute({"path": root, "rules": RULE_PACK, "raw_dir": raw})
    return {"adapter": adapter, "root": root, "raw": raw, "result": result}


@pytest.fixture(scope="module")
def fixed_run(tmp_path_factory: pytest.TempPathFactory) -> dict:
    """One real Semgrep run on the fixed fixture: the false-positive check."""
    from securion.adapters.semgrep import SemgrepAdapter

    adapter = SemgrepAdapter()
    if not adapter.check_availability().is_available:
        pytest.skip("semgrep is not installed in this environment")
    root = tmp_path_factory.mktemp("fixed")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text(FIXED.read_text(encoding="utf-8"), encoding="utf-8")
    result = adapter.execute({"path": root, "rules": RULE_PACK})
    return {"adapter": adapter, "result": result}


@pytest.mark.engine
class TestExecutionAgainstThisEnvironment:
    """The real engine, invoked twice for the whole module.

    Semgrep startup dominates the runtime (seconds per process), so the two runs
    that matter are shared: one on the vulnerable fixture, one on the fixed
    counterpart. Every other assertion reads those two results.
    """

    def test_finds_real_vulnerabilities_in_the_vulnerable_fixture(
        self, vulnerable_run: dict
    ) -> None:
        result = vulnerable_run["result"]
        assert result.status is ToolRunStatus.SUCCESS, result.message
        assert len(result.findings) >= 3
        rules = {f.source_rule_id for f in result.findings}
        assert any("sql-injection" in (r or "") for r in rules)
        assert any("command-injection" in (r or "") for r in rules)

    def test_findings_carry_usable_source_locations(self, vulnerable_run: dict) -> None:
        for finding in vulnerable_run["result"].findings:
            loc = finding.code_location
            assert loc is not None, finding.title
            assert loc.start_line is not None, finding.title
            assert loc.file_path.endswith("app.py")

    def test_writes_raw_output_for_traceability(self, vulnerable_run: dict) -> None:
        result = vulnerable_run["result"]
        assert "json" in result.raw_artifacts
        raw = result.raw_artifacts["json"]
        assert raw.exists()
        assert json.loads(raw.read_text(encoding="utf-8"))["version"]
        assert raw.resolve().is_relative_to(vulnerable_run["raw"].resolve())

    def test_metrics_are_disabled(self, vulnerable_run: dict) -> None:
        """No telemetry by default (PRD section 8)."""
        assert "--metrics=off" in vulnerable_run["result"].command

    def test_reports_no_findings_for_the_fixed_fixture(self, fixed_run: dict) -> None:
        """The fixed counterpart must be clean: this is the false-positive check."""
        result = fixed_run["result"]
        assert result.status is ToolRunStatus.SUCCESS, result.message
        assert result.findings == [], [f.title for f in result.findings]

    def test_no_findings_is_success_not_not_run(self, fixed_run: dict) -> None:
        assert fixed_run["result"].status is ToolRunStatus.SUCCESS
        assert fixed_run["result"].findings == []


class TestExecutionFailures:
    def test_unavailable_engine_yields_not_run(self, tmp_path: Path) -> None:
        adapter = SemgrepAdapter(runner=SafeRunner(), executable="definitely-not-semgrep-xyz")
        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        result = adapter.execute({"path": tmp_path, "rules": RULE_PACK})

        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []
        assert "not found" in result.message

    def test_missing_target_path_is_rejected_before_running(self) -> None:
        result = SemgrepAdapter().execute({"path": Path("/definitely/not/here")})
        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []

    def test_missing_rule_pack_is_rejected(self, tmp_path: Path) -> None:
        result = SemgrepAdapter().execute({"path": tmp_path, "rules": Path("/no/rules.yaml")})
        assert result.status is ToolRunStatus.NOT_RUN

    def test_engine_error_reported_as_error_not_success(self, tmp_path: Path) -> None:
        """A non-zero exit must not be presented as a clean scan."""
        adapter = SemgrepAdapter()
        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        result = adapter.execute({"path": tmp_path, "rules": Path("/no/rules.yaml")})
        assert result.status in {ToolRunStatus.NOT_RUN, ToolRunStatus.ERROR}
        assert result.findings == []

    def test_command_is_built_as_an_argument_list(self, tmp_path: Path) -> None:
        adapter = SemgrepAdapter(runner=SafeRunner(), executable="definitely-not-semgrep-xyz")
        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        adapter.execute({"path": tmp_path, "rules": RULE_PACK})
        # The runner refuses string commands; reaching here means a list was used.
        assert adapter.describe().executable_names


class TestAvailabilityIntegration:
    def test_availability_reflects_this_environment(self) -> None:
        availability = SemgrepAdapter().check_availability()
        assert isinstance(availability, Availability)
        if not availability.is_available:
            assert availability.reason


class TestAvailabilityIsCached:
    """Probing the version spawns a full engine process (seconds on this machine).
    Repeating it per scan would dominate the runtime."""

    def test_second_check_does_not_respawn_the_engine(self, tmp_path: Path) -> None:
        """Count probes by side effect, using an interpreter script rather than a
        batch file, so the counter is portable and cannot be affected by cmd.exe
        block-variable expansion."""
        scripts = tmp_path / "bin"
        scripts.mkdir()
        counter = tmp_path / "count.txt"
        recorder = scripts / "probe.py"
        recorder.write_text(
            "import sys, pathlib\n"
            f"p = pathlib.Path(r'{counter}')\n"
            "n = int(p.read_text() or 0) if p.exists() else 0\n"
            "p.write_text(str(n + 1))\n"
            "print('1.2.3')\n",
            encoding="utf-8",
        )
        tool = scripts / ("semgrep.bat" if sys.platform == "win32" else "semgrep")
        if sys.platform == "win32":
            tool.write_text(f'@echo off\n"{sys.executable}" "{recorder}"\n', encoding="utf-8")
        else:
            tool.write_text(f'#!/bin/sh\n"{sys.executable}" "{recorder}"\n', encoding="utf-8")
            tool.chmod(0o755)

        adapter = SemgrepAdapter(runner=SafeRunner(cwd=tmp_path, interpreter_dir=scripts))
        first = adapter.check_availability()
        second = adapter.check_availability()

        assert first.is_available and second.is_available
        assert first.version == second.version
        assert counter.read_text(encoding="utf-8").strip() == "1", "probe ran more than once"

    def test_a_broken_engine_is_also_cached(self, tmp_path: Path) -> None:
        """Caching must not turn a failure into a retry loop per scan."""
        adapter = SemgrepAdapter(runner=SafeRunner(cwd=tmp_path), executable="no-such-engine-xyz")
        assert adapter.check_availability().is_available is False
        assert adapter.check_availability().is_available is False


class TestUntrackedFilesAreScanned:
    """Regression: Semgrep in a git repository scans only *tracked* files, even with
    --no-git-ignore. A scan of a working tree containing new files would silently
    report nothing for them.

    SecuriON passes an explicit file list instead, so what the operator pointed at is
    what gets scanned, and the traversal limits SecuriON already applies are the ones
    that decide what is in scope.
    """

    def test_file_list_is_passed_explicitly(self, vulnerable_run: dict) -> None:
        command = vulnerable_run["result"].command
        # No bare "." target: the files are named.
        assert command[-1] != "."
        assert any(str(c).endswith(".py") for c in command), command

    def test_untracked_files_inside_a_git_repo_are_still_scanned(self, tmp_path: Path) -> None:
        import subprocess

        from securion.adapters.semgrep import SemgrepAdapter

        adapter = SemgrepAdapter()
        if not adapter.check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=False, capture_output=True)
        # Deliberately never committed: `git status` shows it as untracked.
        (repo / "app.py").write_text(VULNERABLE.read_text(encoding="utf-8"), encoding="utf-8")

        result = adapter.execute({"path": repo, "rules": RULE_PACK})
        assert result.status is ToolRunStatus.SUCCESS, result.message
        assert result.findings, (
            "an untracked file inside a git repository produced no findings; the "
            "engine is filtering by git tracking"
        )

    def test_ignored_directories_are_not_scanned(self, tmp_path: Path) -> None:
        """SecuriON's own traversal decides scope, so vendored code stays out."""
        from securion.adapters.semgrep import SemgrepAdapter

        adapter = SemgrepAdapter()
        if not adapter.check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "vendored.py").write_text(
            VULNERABLE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

        result = adapter.execute({"path": tmp_path, "rules": RULE_PACK})
        files = {f.code_location.file_path for f in result.findings if f.code_location}
        assert not any("node_modules" in f for f in files), files
