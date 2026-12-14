"""Engine detection (V2.1 §3, §4, §8). Read-only: never downloads or modifies a host.

The tests inject `which` and a version probe, so they exercise the decision logic and
never launch a real binary. One test does call the real probe against `sys.executable`
to prove the subprocess path is sound.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from securion.engines import (
    ENGINES,
    ENGINES_BY_ID,
    Detection,
    EngineDefinition,
    EngineStatus,
    InstallMethod,
    detect,
    detect_all,
)


def engine(**overrides) -> EngineDefinition:
    defaults = {
        "engine_id": "test-engine",
        "display_name": "Test Engine",
        "executable_names": ("test-engine",),
        "install_method": InstallMethod.PIP,
        "official_source": "https://example.test/releases",
    }
    defaults.update(overrides)
    return EngineDefinition(**defaults)


def which_returning(path: str | None):
    return lambda name: path if path else None


class TestStatusVocabulary:
    def test_the_v2_statuses_exist(self) -> None:
        assert {status.value for status in EngineStatus} == {
            "available",
            "missing",
            "incompatible",
            "needs_configuration",
            "error",
            "not_required",
        }


class TestEngineCatalogue:
    def test_the_six_v2_engines_are_defined(self) -> None:
        assert {e.engine_id for e in ENGINES} == {
            "zap",
            "mobsf",
            "semgrep",
            "gitleaks",
            "osv-scanner",
            "adb",
        }

    def test_every_engine_declares_an_official_source(self) -> None:
        for definition in ENGINES:
            assert definition.official_source.startswith("https://"), definition.engine_id

    def test_adb_is_not_described_as_a_scanner(self) -> None:
        assert ENGINES_BY_ID["adb"].is_scanner is False

    def test_the_scanners_are_described_as_scanners(self) -> None:
        for engine_id in ("zap", "mobsf", "semgrep", "gitleaks", "osv-scanner"):
            assert ENGINES_BY_ID[engine_id].is_scanner is True

    def test_the_unused_engines_say_so(self) -> None:
        """Gitleaks and OSV-Scanner are documented decisions, not silent gaps."""
        assert "not used" in ENGINES_BY_ID["gitleaks"].notes.lower()
        assert "not used" in ENGINES_BY_ID["osv-scanner"].notes.lower()

    def test_services_are_marked_as_services(self) -> None:
        assert ENGINES_BY_ID["zap"].is_service
        assert ENGINES_BY_ID["mobsf"].is_service
        assert not ENGINES_BY_ID["semgrep"].is_service

    def test_lookup_by_id(self) -> None:
        assert ENGINES_BY_ID["semgrep"].display_name == "Semgrep"


class TestDetection:
    def test_a_found_executable_is_available_with_its_version(self) -> None:
        result = detect(
            engine(),
            which=which_returning("/usr/bin/test-engine"),
            probe=lambda _: "1.2.3",
        )

        assert result.status is EngineStatus.AVAILABLE
        assert result.path == "/usr/bin/test-engine"
        assert result.version == "1.2.3"
        assert result.is_usable

    def test_an_absent_executable_is_missing_not_available(self) -> None:
        result = detect(engine(), which=which_returning(None), probe=lambda _: None)

        assert result.status is EngineStatus.MISSING
        assert not result.is_usable
        assert "not found" in result.detail

    def test_a_found_executable_whose_version_cannot_be_read_is_an_error(self) -> None:
        """Found but unusable is not available: the manager must not claim it works."""
        result = detect(engine(), which=which_returning("/x/test-engine"), probe=lambda _: None)

        assert result.status is EngineStatus.ERROR
        assert not result.is_usable
        assert "version could not be read" in result.detail

    def test_the_first_matching_name_wins(self) -> None:
        seen: list[str] = []

        def which(name: str) -> str | None:
            seen.append(name)
            return "/found/semgrep" if name == "semgrep" else None

        result = detect(ENGINES_BY_ID["semgrep"], which=which, probe=lambda _: "1.0.0")

        assert result.path == "/found/semgrep"
        assert seen[0] == "semgrep"

    def test_probe_receives_the_resolved_path(self) -> None:
        probed: list[str] = []
        detect(
            engine(),
            which=which_returning("/opt/test-engine"),
            probe=lambda path: probed.append(path) or "9.9",
        )

        assert probed == ["/opt/test-engine"]


class TestRegisteredPathIsAdvisory:
    def test_a_recorded_path_is_used_when_it_still_exists(self, tmp_path: Path) -> None:
        binary = tmp_path / "test-engine"
        binary.write_text("", encoding="utf-8")

        result = detect(
            engine(),
            which=which_returning(None),
            probe=lambda _: "2.0",
            registered_path=str(binary),
        )

        assert result.status is EngineStatus.AVAILABLE
        assert result.path == str(binary)

    def test_a_stale_recorded_path_falls_back_to_path_and_says_so(self) -> None:
        """The setup registry is advisory (V2.1 §6); a moved tool must not be reported
        present, and the fallback must be visible in the detail."""
        result = detect(
            engine(),
            which=which_returning("/new/location/test-engine"),
            probe=lambda _: "3.0",
            registered_path="/old/location/test-engine",
        )

        assert result.status is EngineStatus.AVAILABLE
        assert result.path == "/new/location/test-engine"
        assert "no longer exists" in result.detail

    def test_a_stale_recorded_path_with_nothing_else_is_missing(self) -> None:
        result = detect(
            engine(),
            which=which_returning(None),
            probe=lambda _: None,
            registered_path="/gone/test-engine",
        )

        assert result.status is EngineStatus.MISSING


class TestServiceEngines:
    def test_an_engine_without_an_executable_needs_configuration(self) -> None:
        """A service is configured by endpoint, not located on PATH. Reporting it
        MISSING because no binary exists would be the wrong instruction."""
        result = detect(engine(executable_names=()), which=which_returning(None))

        assert result.status is EngineStatus.NEEDS_CONFIGURATION


class TestDetectAll:
    def test_returns_one_result_per_engine_in_v2_order(self) -> None:
        results = detect_all(which=which_returning(None), probe=lambda _: None)

        assert [r.engine_id for r in results] == [e.engine_id for e in ENGINES]

    def test_a_detection_serialises_for_the_cli(self) -> None:
        payload = detect(engine(), which=which_returning("/bin/t"), probe=lambda _: "1.0").to_dict()

        assert payload["engine_id"] == "test-engine"
        assert payload["status"] == "available"
        assert payload["usable"] is True


class TestRealProbe:
    def test_the_default_probe_reads_a_real_version(self) -> None:
        """The injected probe is fake everywhere else; this proves the real one works,
        using the interpreter itself as the subject."""
        from securion.engines import _default_probe

        version = _default_probe(sys.executable)

        assert version is not None
        assert "python" in version.lower() or version[0].isdigit()

    def test_the_probe_returns_none_for_a_nonexistent_binary(self) -> None:
        from securion.engines import _default_probe

        assert _default_probe("/definitely/not/here") is None


@pytest.mark.parametrize("engine_id", ["zap", "mobsf", "semgrep", "gitleaks", "osv-scanner", "adb"])
def test_every_engine_can_be_detected_without_raising(engine_id: str) -> None:
    result = detect(ENGINES_BY_ID[engine_id], which=which_returning(None), probe=lambda _: None)
    assert isinstance(result, Detection)


class TestVersionCompatibility:
    """V2.1 §4 step 3: validate that a detected installation is supported."""

    def test_a_version_below_the_minimum_is_incompatible(self) -> None:
        definition = engine(minimum_version="2.0.0")
        result = detect(
            definition, which=which_returning("/bin/test-engine"), probe=lambda _: "1.9.9"
        )

        assert result.status is EngineStatus.INCOMPATIBLE
        assert not result.is_usable
        assert "1.9.9" in result.detail

    def test_the_minimum_version_itself_is_accepted(self) -> None:
        definition = engine(minimum_version="2.0.0")
        result = detect(
            definition, which=which_returning("/bin/test-engine"), probe=lambda _: "2.0.0"
        )

        assert result.status is EngineStatus.AVAILABLE

    def test_a_newer_version_is_accepted(self) -> None:
        definition = engine(minimum_version="2.0.0")
        result = detect(
            definition, which=which_returning("/bin/test-engine"), probe=lambda _: "2.1.0"
        )

        assert result.status is EngineStatus.AVAILABLE

    def test_a_version_prefixed_with_a_name_is_still_parsed(self) -> None:
        """Engines print `semgrep 1.189.0` or `v1.189.0`; the number is what matters."""
        definition = engine(minimum_version="2.0.0")
        result = detect(
            definition,
            which=which_returning("/bin/test-engine"),
            probe=lambda _: "test-engine 2.5.1",
        )

        assert result.status is EngineStatus.AVAILABLE
        assert result.version == "test-engine 2.5.1"

    def test_an_unparseable_version_does_not_fail_the_engine(self) -> None:
        """A tool that prints something odd is found, not rejected. Guessing that it is
        too old would be worse than admitting the version could not be compared."""
        definition = engine(minimum_version="2.0.0")
        result = detect(
            definition,
            which=which_returning("/bin/test-engine"),
            probe=lambda _: "built from source",
        )

        assert result.status is EngineStatus.AVAILABLE

    def test_without_a_minimum_no_comparison_happens(self) -> None:
        result = detect(engine(), which=which_returning("/bin/t"), probe=lambda _: "0.0.1")

        assert result.status is EngineStatus.AVAILABLE

    def test_semgrep_declares_no_minimum_yet_so_nothing_is_rejected(self) -> None:
        """A minimum that is not verified against real releases would invent a rule."""
        assert ENGINES_BY_ID["semgrep"].minimum_version is None
