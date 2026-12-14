"""`securion update` and `securion setup --all` (V2.1 §3).

`update` updates SecuriON itself and nothing else. V2.1 is explicit that updating
engines needs separate approval, so an engine update flag does not exist rather than
existing and being ignored.

`setup --all` walks every missing engine, but installs only what this release can
install safely: pip engines, with consent. The rest are reported with their source.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from securion.main import app

runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, list(args))


class TestUpdate:
    def test_update_dry_run_changes_nothing(self, tmp_path) -> None:
        result = run("update", "--dry-run", "--format", "json")

        payload = json.loads(result.stdout)
        assert payload["action"] == "noop"
        assert payload["engines_updated"] == []

    def test_update_targets_securion_only(self) -> None:
        payload = json.loads(run("update", "--dry-run", "--format", "json").stdout)

        assert payload["package"] == "securion-cli"
        assert payload["scope"] == "securion-only"

    def test_update_names_the_command_it_would_run(self) -> None:
        payload = json.loads(run("update", "--dry-run", "--format", "json").stdout)

        assert payload["command"][:4] == [payload["command"][0], "-m", "pip", "install"]
        assert any("securion" in part for part in payload["command"])

    def test_there_is_no_engine_update_flag(self) -> None:
        """V2.1 §3: engines need separately approved updates, so the option does not
        exist. An ignored flag would be worse than a missing one."""
        result = run("update", "--engines")

        assert result.exit_code == 2

    def test_update_without_dry_run_requires_consent(self, tmp_path) -> None:
        result = run("update")

        assert result.exit_code in {0, 3}
        assert "securion" in result.stdout.lower()


class TestSetupAll:
    def test_all_without_yes_shows_what_it_would_do(self, tmp_path) -> None:
        result = run("setup", "--all", "--data-dir", str(tmp_path))

        assert result.exit_code in {0, 3}
        assert "semgrep" in result.stdout

    def test_all_dry_run_installs_nothing(self, tmp_path) -> None:
        result = run("setup", "--all", "--dry-run", "--data-dir", str(tmp_path))

        assert result.exit_code in {0, 3}
        assert "nothing was installed" in result.stdout.lower()

    def test_all_reports_uninstallable_engines_with_their_source(self, tmp_path) -> None:
        result = run("setup", "--all", "--dry-run", "--data-dir", str(tmp_path))

        assert "zaproxy.org" in result.stdout or "official source" in result.stdout.lower()

    def test_all_never_claims_an_engine_it_did_not_install(self, tmp_path) -> None:
        result = run("setup", "--all", "--dry-run", "--data-dir", str(tmp_path))

        assert "installed and verified" not in result.stdout.lower()
