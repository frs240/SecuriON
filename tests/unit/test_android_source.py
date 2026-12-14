"""Android source analysis tests (SECURITY_TEST_MATRIX.md 5.1, Android rows).

Fixtures under `tests/fixtures/android/source-java` pair vulnerable and fixed Java and
Kotlin. Both directions matter: a rule that misses the vulnerable file is a gap, and a
rule that fires on the fixed file is a false positive. The recorded Semgrep output
(`real_output.json`) is real engine output, captured from Semgrep 1.189.0.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from securion.adapters.android_source import (
    DEFAULT_RULE_PACK,
    AndroidSourceAdapter,
    AndroidSourceRequest,
)
from securion.adapters.base import AdapterCapability
from securion.models import Severity, ToolRunStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "android" / "source-java"
VULNERABLE = FIXTURES / "vulnerable"
FIXED = FIXTURES / "fixed"
RECORDED = FIXTURES / "real_output.json"


def semgrep_available() -> bool:
    return AndroidSourceAdapter().check_availability().is_available


@pytest.fixture(scope="module")
def recorded() -> dict:
    return json.loads(RECORDED.read_text(encoding="utf-8"))


class TestRulePack:
    def test_pack_exists(self) -> None:
        assert DEFAULT_RULE_PACK.exists()

    def test_pack_is_java_and_kotlin_only(self) -> None:
        """Manifest configuration belongs to the APK adapter, which reads the compiled
        manifest. Duplicating it here would double-count every manifest finding."""
        import yaml

        document = yaml.safe_load(DEFAULT_RULE_PACK.read_text(encoding="utf-8"))
        languages: set[str] = set()
        for rule in document["rules"]:
            languages.update(rule["languages"])
        assert languages == {"java", "kotlin"}

    def test_every_rule_states_impact_and_recommendation(self) -> None:
        import yaml

        document = yaml.safe_load(DEFAULT_RULE_PACK.read_text(encoding="utf-8"))
        for rule in document["rules"]:
            metadata = rule.get("metadata") or {}
            assert rule.get("message"), rule["id"]
            assert metadata.get("impact"), rule["id"]
            assert metadata.get("recommendation"), rule["id"]

    def test_every_rule_has_a_category(self) -> None:
        import yaml

        document = yaml.safe_load(DEFAULT_RULE_PACK.read_text(encoding="utf-8"))
        for rule in document["rules"]:
            assert (rule.get("metadata") or {}).get("category"), rule["id"]

    def test_rule_ids_are_namespaced(self) -> None:
        import yaml

        document = yaml.safe_load(DEFAULT_RULE_PACK.read_text(encoding="utf-8"))
        for rule in document["rules"]:
            assert rule["id"].startswith("securion.android."), rule["id"]


class TestDescriptor:
    def test_targets_android_source(self) -> None:
        assert AndroidSourceAdapter.describe().target_types == frozenset({"android_source"})

    def test_declares_sast_and_no_network(self) -> None:
        descriptor = AndroidSourceAdapter.describe()
        assert AdapterCapability.SAST in descriptor.capabilities
        assert descriptor.requires_network is False

    def test_reports_unavailable_when_semgrep_is_absent(self, tmp_path: Path) -> None:
        from securion.adapters.semgrep import SemgrepAdapter
        from securion.core.subprocess import SafeRunner

        adapter = AndroidSourceAdapter(
            semgrep=SemgrepAdapter(runner=SafeRunner(), executable="definitely-not-semgrep-xyz")
        )
        availability = adapter.check_availability()
        assert availability.is_available is False
        assert "not found" in availability.reason or "unavailable" in availability.reason

    def test_reports_unavailable_when_the_pack_is_missing(self, tmp_path: Path) -> None:
        adapter = AndroidSourceAdapter(rule_pack=tmp_path / "absent.yaml")
        assert adapter.check_availability().is_available is False


class TestParsing:
    def _findings(self, recorded: dict) -> list:
        return AndroidSourceAdapter().parse(recorded)

    def test_one_finding_per_result(self, recorded: dict) -> None:
        assert len(self._findings(recorded)) == len(recorded["results"])

    def test_findings_are_attributed_to_this_adapter(self, recorded: dict) -> None:
        for finding in self._findings(recorded):
            assert finding.source_adapter == "securion-android-source"

    def test_rule_ids_are_preserved(self, recorded: dict) -> None:
        rules = {f.source_rule_id for f in self._findings(recorded)}
        assert any(r and r.startswith("securion.android.") for r in rules)

    def test_source_locations_survive(self, recorded: dict) -> None:
        for finding in self._findings(recorded):
            assert finding.code_location is not None
            assert finding.code_location.file_path
            assert finding.code_location.start_line

    def test_static_matches_are_potential_not_confirmed(self, recorded: dict) -> None:
        from securion.models import ValidationStatus

        for finding in self._findings(recorded):
            assert finding.validation_status is not ValidationStatus.CONFIRMED

    def test_severity_maps_from_engine(self, recorded: dict) -> None:
        severities = {f.severity for f in self._findings(recorded)}
        assert Severity.HIGH in severities  # ERROR in Semgrep
        assert Severity.UNKNOWN not in severities

    def test_malformed_payload_raises(self) -> None:
        with pytest.raises((ValueError, KeyError, TypeError)):
            AndroidSourceAdapter().parse({"not": "semgrep output"})


class TestProjectDetection:
    def test_recognises_a_gradle_project(self, tmp_path: Path) -> None:
        (tmp_path / "build.gradle").write_text("android { }", encoding="utf-8")
        assert AndroidSourceAdapter().is_android_project(tmp_path) is True

    def test_recognises_a_manifest(self, tmp_path: Path) -> None:
        (tmp_path / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
        assert AndroidSourceAdapter().is_android_project(tmp_path) is True

    def test_recognises_nested_gradle_files(self, tmp_path: Path) -> None:
        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "build.gradle.kts").write_text("", encoding="utf-8")
        assert AndroidSourceAdapter().is_android_project(tmp_path) is True

    def test_a_plain_directory_is_not_mistaken_for_android(self, tmp_path: Path) -> None:
        (tmp_path / "main.py").write_text("x = 1", encoding="utf-8")
        assert AndroidSourceAdapter().is_android_project(tmp_path) is False

    def test_missing_path_is_not_a_project(self, tmp_path: Path) -> None:
        assert AndroidSourceAdapter().is_android_project(tmp_path / "absent") is False


class TestFailurePaths:
    def test_missing_path_yields_not_run(self) -> None:
        result = AndroidSourceAdapter().execute(AndroidSourceRequest(path=Path("/nope/nope")))
        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []

    def test_missing_pack_yields_not_run(self, tmp_path: Path) -> None:
        adapter = AndroidSourceAdapter(rule_pack=tmp_path / "absent.yaml")
        result = adapter.execute(AndroidSourceRequest(path=tmp_path))
        assert result.status is ToolRunStatus.NOT_RUN

    def test_absent_engine_yields_not_run(self, tmp_path: Path) -> None:
        from securion.adapters.semgrep import SemgrepAdapter
        from securion.core.subprocess import SafeRunner

        adapter = AndroidSourceAdapter(
            semgrep=SemgrepAdapter(
                runner=SafeRunner(),
                executable="definitely-not-semgrep-xyz",
                rule_pack=DEFAULT_RULE_PACK,
            )
        )
        (tmp_path / "A.java").write_text("class A {}", encoding="utf-8")
        result = adapter.execute(AndroidSourceRequest(path=tmp_path))
        assert result.status is ToolRunStatus.NOT_RUN
        assert "not found" in result.message or "unavailable" in result.message

    def test_non_android_directory_is_scanned_with_a_note(self, tmp_path: Path) -> None:
        """Warning beats refusing: an operator may point at one module."""
        if not semgrep_available():
            pytest.skip("semgrep is not installed")
        (tmp_path / "Thing.java").write_text("class Thing {}", encoding="utf-8")
        result = AndroidSourceAdapter().execute(AndroidSourceRequest(path=tmp_path))
        assert result.status is ToolRunStatus.SUCCESS
        assert "no Android project markers" in result.message


@pytest.mark.engine
class TestAgainstTheRealEngine:
    """The engine runs on the paired fixtures: detection and false positives alike."""

    @pytest.fixture(autouse=True)
    def require_semgrep(self) -> None:
        if not semgrep_available():
            pytest.skip("semgrep is not installed in this environment")

    def _run(self, root: Path) -> list:
        return AndroidSourceAdapter().execute(AndroidSourceRequest(path=root)).findings

    def test_finds_the_vulnerable_java_and_kotlin_issues(self) -> None:
        findings = self._run(VULNERABLE)
        rules = {f.source_rule_id for f in findings}
        for expected in (
            "securion.android.sqlite-injection",
            "securion.android.webview-javascript-interface",
            "securion.android.shared-preferences-secret",
            "securion.android.weak-crypto",
            "securion.android.hardcoded-key",
            "securion.android.sensitive-logging",
            "securion.android.runtime-exec",
            "securion.android.implicit-intent-secret",
        ):
            assert expected in rules, f"{expected} did not fire; got {sorted(rules)}"

    def test_covers_kotlin_as_well_as_java(self) -> None:
        findings = self._run(VULNERABLE)
        files = {f.code_location.file_path for f in findings if f.code_location}
        assert any(f.endswith(".java") for f in files), files
        assert any(f.endswith(".kt") for f in files), files

    def test_reports_no_findings_for_the_fixed_sources(self) -> None:
        """The false-positive check: the fixed pair must be clean."""
        assert self._run(FIXED) == []

    def test_findings_carry_usable_locations(self) -> None:
        for finding in self._run(VULNERABLE):
            assert finding.code_location is not None
            assert finding.code_location.start_line
            assert finding.code_location.file_path

    def test_engine_version_is_recorded(self) -> None:
        findings = self._run(VULNERABLE)
        assert findings
        assert all(f.source_tool_version for f in findings)

    def test_writes_raw_output(self, tmp_path: Path) -> None:
        result = AndroidSourceAdapter().execute(
            AndroidSourceRequest(path=VULNERABLE, raw_dir=tmp_path / "raw")
        )
        assert "json" in result.raw_artifacts
        assert result.raw_artifacts["json"].exists()

    def test_no_findings_is_success_not_not_run(self) -> None:
        result = AndroidSourceAdapter().execute(AndroidSourceRequest(path=FIXED))
        assert result.status is ToolRunStatus.SUCCESS
        assert result.findings == []


class TestAgainstRecordedOutput:
    """Parsing is also checked against recorded engine output, so the parser stays
    covered on a machine with no Semgrep installed."""

    def test_recording_covers_both_languages(self, recorded: dict) -> None:
        paths = {r["path"].replace("\\", "/").split("/")[-1] for r in recorded["results"]}
        assert any(p.endswith(".java") for p in paths)
        assert any(p.endswith(".kt") for p in paths)

    def test_recording_has_no_engine_errors(self, recorded: dict) -> None:
        assert not recorded.get("errors")

    def test_recording_only_covers_the_vulnerable_tree(self, recorded: dict) -> None:
        """A finding in the fixed tree would mean the pack has a false positive."""
        for result in recorded["results"]:
            assert "fixed" not in result["path"].replace("\\", "/")

    def test_parse_is_deterministic(self, recorded: dict) -> None:
        first = [f.fingerprint for f in AndroidSourceAdapter().parse(recorded)]
        second = [f.fingerprint for f in AndroidSourceAdapter().parse(recorded)]
        assert first == second

    def test_distinct_locations_get_distinct_fingerprints(self, recorded: dict) -> None:
        findings = AndroidSourceAdapter().parse(recorded)
        assert len({f.fingerprint for f in findings}) == len(findings)


def test_semgrep_is_actually_present_for_the_engine_tests() -> None:
    """Guard: if the engine is missing, the engine tests skip, and this test records
    that fact so a silent all-skip is visible in the run."""
    if (
        not shutil.which("semgrep")
        and not Path("D:/Document/Project/SecuriON/.venv/Scripts/semgrep.exe").exists()
    ):
        pytest.skip("semgrep not installed; engine coverage skipped")


class TestGradleDependenciesInSourceScan:
    """MOB-I: build files are part of the source assessment."""

    def test_a_dynamic_version_in_a_build_file_is_reported(self, tmp_path: Path) -> None:
        from securion.adapters.android_source import AndroidSourceAdapter, AndroidSourceRequest

        project = tmp_path / "app"
        project.mkdir()
        (project / "build.gradle").write_text(
            "dependencies {\n    implementation 'com.example:a:1.+'\n}\n", encoding="utf-8"
        )

        adapter = AndroidSourceAdapter()
        if not adapter.check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        result = adapter.execute(AndroidSourceRequest(path=project))

        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert "android.gradle-dynamic-version" in rule_ids

    def test_the_dependency_inventory_is_written_as_an_artifact(self, tmp_path: Path) -> None:
        from securion.adapters.android_source import AndroidSourceAdapter, AndroidSourceRequest

        project = tmp_path / "app"
        project.mkdir()
        (project / "build.gradle").write_text(
            "repositories { jcenter() }\n"
            "dependencies {\n    implementation 'com.example:a:1.0.0'\n}\n",
            encoding="utf-8",
        )
        raw = tmp_path / "raw"

        adapter = AndroidSourceAdapter()
        if not adapter.check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        result = adapter.execute(AndroidSourceRequest(path=project, raw_dir=raw))

        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert "android.gradle-unmaintained-repository" in rule_ids
        assert any("dependencies" in name for name in result.raw_artifacts)

    def test_a_project_without_build_files_is_unaffected(self, tmp_path: Path) -> None:
        from securion.adapters.android_source import AndroidSourceAdapter, AndroidSourceRequest

        project = tmp_path / "app"
        project.mkdir()
        (project / "Sample.java").write_text("class Sample {}\n", encoding="utf-8")

        adapter = AndroidSourceAdapter()
        if not adapter.check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        result = adapter.execute(AndroidSourceRequest(path=project))

        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert not any(rule_id.startswith("android.gradle-") for rule_id in rule_ids)
