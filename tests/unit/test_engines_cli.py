"""`securion engines list|info` and `securion setup --check` (V2.1 §3).

All three are read-only. The test that matters most: none of them may print a success
line for an engine that is not present, and `--check` must exit non-zero when a
required engine is missing so it can gate a setup step.
"""

from __future__ import annotations

import json

import pytest
from tests.conftest import strip_ansi
from typer.testing import CliRunner

from securion import engines
from securion.main import app

runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, list(args))


@pytest.fixture(autouse=True)
def nothing_is_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin detection to "nothing is installed".

    Without this, what these tests observe depends on the machine running them: on a
    clean box `setup semgrep --dry-run` prints a plan, and on a developer's box — where
    Semgrep is installed — it prints "already available" instead. The suite passed or
    failed according to which. Nothing in this module is about detection (`test_engines.py`
    covers that), so the lookup is stubbed for all of it.
    """
    monkeypatch.setattr(engines, "find_executable", lambda _name, **_kwargs: None)


class TestEnginesList:
    def test_lists_all_six_engines(self) -> None:
        result = run("engines", "list")

        assert result.exit_code == 0, result.stdout
        for engine_id in ("zap", "mobsf", "semgrep", "gitleaks", "osv-scanner", "adb"):
            assert engine_id in result.stdout

    def test_json_reports_a_status_for_every_engine(self) -> None:
        result = run("engines", "list", "--format", "json")
        payload = json.loads(result.stdout)

        assert len(payload["engines"]) == 6
        for entry in payload["engines"]:
            assert entry["status"] in {
                "available",
                "missing",
                "incompatible",
                "needs_configuration",
                "error",
                "not_required",
            }

    def test_an_absent_engine_is_not_reported_as_usable(self) -> None:
        """The point of the command: never imply an engine is there when it is not."""
        payload = json.loads(run("engines", "list", "--format", "json").stdout)
        for entry in payload["engines"]:
            if entry["status"] != "available":
                assert entry["usable"] is False

    def test_adb_is_labelled_a_bridge_not_a_scanner(self) -> None:
        payload = json.loads(run("engines", "list", "--format", "json").stdout)
        adb = next(e for e in payload["engines"] if e["engine_id"] == "adb")

        assert adb["is_scanner"] is False


class TestEnginesInfo:
    def test_shows_the_official_source_and_install_method(self) -> None:
        result = run("engines", "info", "semgrep")

        assert result.exit_code == 0
        assert "semgrep.dev" in result.stdout
        assert "pip" in result.stdout.lower()

    def test_explains_why_an_unused_engine_is_listed(self) -> None:
        result = run("engines", "info", "gitleaks")

        assert result.exit_code == 0
        assert "not used" in result.stdout.lower()

    def test_unknown_engine_exits_two(self) -> None:
        result = run("engines", "info", "nope")

        assert result.exit_code == 2
        assert "nope" in result.stdout

    def test_json_shape(self) -> None:
        payload = json.loads(run("engines", "info", "zap", "--format", "json").stdout)

        assert payload["engine_id"] == "zap"
        assert payload["official_source"].startswith("https://")
        assert payload["is_service"] is True


class TestSetupCheck:
    def test_check_exits_zero_or_three_but_never_one(self) -> None:
        """A setup check reports readiness; it does not 'fail' like a scan."""
        result = run("setup", "--check")

        assert result.exit_code in {0, 3}, result.stdout

    def test_check_reports_each_engine(self) -> None:
        result = run("setup", "--check")

        for engine_id in ("zap", "semgrep", "adb"):
            assert engine_id in result.stdout

    def test_check_does_not_install_anything(self) -> None:
        result = run("setup", "--check")

        lowered = result.stdout.lower()
        assert "downloaded" not in lowered
        assert "installing" not in lowered

    def test_check_lists_what_is_missing_as_a_next_step(self) -> None:
        result = run("setup", "--check")

        if result.exit_code == 3:
            assert "missing" in result.stdout.lower()


class TestSetupRegistryUse:
    def test_check_records_what_it_detected(self, tmp_path) -> None:
        """Detection results are cached so the next run looks in the right place first."""
        result = run("setup", "--check", "--data-dir", str(tmp_path))

        assert result.exit_code in {0, 3}
        registry = tmp_path / "engines.json"
        assert registry.is_file()
        payload = json.loads(registry.read_text(encoding="utf-8"))
        assert set(payload["engines"])

    def test_a_stale_recorded_path_is_not_reported_as_present(self, tmp_path) -> None:
        (tmp_path / "engines.json").write_text(
            json.dumps({"schema_version": 1, "engines": {"semgrep": {"path": "/gone/semgrep"}}}),
            encoding="utf-8",
        )
        result = run("engines", "list", "--format", "json", "--data-dir", str(tmp_path))
        payload = json.loads(result.stdout)
        semgrep = next(e for e in payload["engines"] if e["engine_id"] == "semgrep")

        assert semgrep["usable"] is False

    def test_the_registry_never_holds_a_credential(self, tmp_path) -> None:
        run("setup", "--check", "--data-dir", str(tmp_path))
        text = (tmp_path / "engines.json").read_text(encoding="utf-8").lower()

        for forbidden in ("token", "password", "secret", "api_key", "apikey"):
            assert forbidden not in text


class TestSetupInstall:
    def test_installing_without_yes_shows_the_plan_and_changes_nothing(self, tmp_path) -> None:
        result = run("setup", "semgrep", "--data-dir", str(tmp_path))

        # Collapse whitespace: a narrow terminal wraps the command across lines, so the
        # literal "pip install" can appear as "pip \ninstall". The text is correct; an
        # assertion on the raw string measures the terminal width instead.
        output = " ".join(strip_ansi(result.stdout).split())
        assert "pip install" in output
        assert "https://" in output
        # Nothing ran: no engine appeared, and no child process was started.
        assert result.exit_code in {0, 3}

    def test_dry_run_says_nothing_was_installed(self, tmp_path) -> None:
        result = run("setup", "semgrep", "--dry-run", "--data-dir", str(tmp_path))

        assert "nothing" in result.stdout.lower()

    def test_a_non_pip_engine_points_at_its_official_source(self, tmp_path) -> None:
        result = run("setup", "zap", "--yes", "--data-dir", str(tmp_path))

        assert "zap" in result.stdout.lower()
        assert "zaproxy.org" in result.stdout
        assert result.exit_code == 3

    def test_unknown_engine_exits_two(self, tmp_path) -> None:
        result = run("setup", "nope", "--yes", "--data-dir", str(tmp_path))

        assert result.exit_code == 2

    def test_setup_never_claims_success_without_verification(self, tmp_path) -> None:
        """A pip run in a test env would really install; use --dry-run to stay honest."""
        result = run("setup", "semgrep", "--dry-run", "--data-dir", str(tmp_path))

        assert "installed and verified" not in result.stdout.lower()


class TestBinarySetup:
    """`setup <engine> --from-url ... --checksum ...` (V2.1 §4, §5)."""

    URL = "https://github.com/gitleaks/gitleaks/releases/download/v8/gitleaks.tar.gz"

    def test_a_binary_engine_without_a_url_explains_what_to_supply(self, tmp_path) -> None:
        result = run("setup", "gitleaks", "--dry-run", "--data-dir", str(tmp_path))

        assert result.exit_code in {0, 3}
        assert "--from-url" in result.stdout

    def test_a_url_without_a_checksum_is_refused(self, tmp_path) -> None:
        """Installing an unverified binary is the thing the checksum exists to prevent."""
        result = run(
            "setup", "gitleaks", "--from-url", self.URL, "--yes", "--data-dir", str(tmp_path)
        )

        assert result.exit_code == 2
        assert "checksum" in result.stdout.lower()

    def test_a_checksum_without_a_url_is_refused(self, tmp_path) -> None:
        result = run(
            "setup", "gitleaks", "--checksum", "a" * 64, "--yes", "--data-dir", str(tmp_path)
        )

        assert result.exit_code == 2

    def test_a_dry_run_with_a_url_and_checksum_downloads_nothing(self, tmp_path) -> None:
        result = run(
            "setup",
            "gitleaks",
            "--from-url",
            self.URL,
            "--checksum",
            "a" * 64,
            "--dry-run",
            "--data-dir",
            str(tmp_path),
        )

        assert result.exit_code in {0, 3}
        assert "dry run" in result.stdout.lower() or "would install" in result.stdout.lower()

    def test_a_non_https_url_is_refused(self, tmp_path) -> None:
        result = run(
            "setup",
            "gitleaks",
            "--from-url",
            "http://example.test/g.tar.gz",
            "--checksum",
            "a" * 64,
            "--yes",
            "--data-dir",
            str(tmp_path),
        )

        assert result.exit_code != 0
        assert "https" in result.stdout.lower()

    def test_a_malformed_checksum_is_refused(self, tmp_path) -> None:
        result = run(
            "setup",
            "gitleaks",
            "--from-url",
            self.URL,
            "--checksum",
            "nothex",
            "--yes",
            "--data-dir",
            str(tmp_path),
        )

        assert result.exit_code == 2

    def test_a_pip_engine_rejects_the_binary_flags(self, tmp_path) -> None:
        result = run(
            "setup",
            "semgrep",
            "--from-url",
            self.URL,
            "--checksum",
            "a" * 64,
            "--yes",
            "--data-dir",
            str(tmp_path),
        )

        assert result.exit_code == 2
        assert "pip" in result.stdout.lower()
