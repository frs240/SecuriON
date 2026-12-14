"""`securion code scan` CLI tests (CLI_UX_SPEC.md, IMPLEMENTATION_PLAN Phase 2).

Adapter selection is explicit in most tests (``--adapters securion-secrets``) so the
suite exercises the real command path without paying Semgrep's per-process startup.
The one test that needs the real engine is marked ``engine``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.conftest import strip_ansi
from typer.testing import CliRunner

from securion.adapters.semgrep import DEFAULT_RULE_PACK
from securion.main import app

runner = CliRunner()

FAKE_SECRET = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
VULNERABLE = Path(__file__).resolve().parents[1] / "fixtures" / "codebase" / "vulnerable.py"
RULE_PACK = DEFAULT_RULE_PACK


def make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def run(args: list[str]):
    return runner.invoke(app, args)


class TestCommandSurface:
    def test_help_documents_the_command(self) -> None:
        result = run(["code", "scan", "--help"])
        assert result.exit_code == 0
        assert "--path" in strip_ansi(result.stdout)
        assert "--adapters" in strip_ansi(result.stdout)

    def test_help_lists_the_advisory_opt_in(self) -> None:
        result = run(["code", "scan", "--help"])
        assert "--allow-advisory-network" in strip_ansi(result.stdout)

    def test_no_longer_reports_not_implemented(self) -> None:
        """Phase 2 replaces the Phase 1 stub for this command."""
        result = run(["code", "scan", "--path", ".", "--adapters", "securion-secrets"])
        assert "NOT IMPLEMENTED" not in result.stdout.upper()

    def test_missing_path_exits_two(self, tmp_path: Path) -> None:
        result = run(
            ["code", "scan", "--path", str(tmp_path / "absent"), "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 2

    def test_unknown_adapter_exits_two(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "not-a-real-adapter",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2
        assert "not-a-real-adapter" in result.stdout

    def test_unknown_profile_exits_two(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            ["code", "scan", "--path", str(root), "--profile", "turbo", "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 2

    def test_network_profiles_are_refused_for_a_local_scan(self, tmp_path: Path) -> None:
        """A codebase scan is static by definition; `passive` here would be a lie."""
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--profile",
                "passive",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2
        assert "static" in result.stdout.lower()


class TestFindingsPath:
    def test_finding_exits_one(self, tmp_path: Path) -> None:
        """Exit 1 signals findings so CI can gate on them."""
        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 1, result.stdout

    def test_clean_scan_exits_zero(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": "import os\nTOKEN = os.environ['TOKEN']\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 0, result.stdout

    def test_terminal_shows_findings_with_locations(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert "settings.py" in result.stdout
        assert "1" in result.stdout  # the line number

    def test_terminal_never_prints_the_secret(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert FAKE_SECRET not in result.stdout

    def test_terminal_states_the_disclaimer(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert "does not prove" in result.stdout.lower()

    def test_terminal_reports_the_scan_id(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        # The scan id must be visible so `report show` can be used on it.
        assert any(len(word) == 36 and word.count("-") == 4 for word in result.stdout.split())


class TestPersistenceAndReports:
    def _scan(self, tmp_path: Path, files: dict[str, str]) -> str:
        root = make_project(tmp_path, files)
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        return payload["scan"]["scan_id"]

    def test_json_format_is_machine_readable(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert payload["schema_version"]
        assert payload["findings"]
        assert "\x1b[" not in result.stdout

    def test_scan_is_listable_afterwards(self, tmp_path: Path) -> None:
        scan_id = self._scan(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        listed = run(["scan", "list", "--data-dir", str(tmp_path)])
        assert scan_id in listed.stdout

    def test_report_show_renders_the_same_findings(self, tmp_path: Path) -> None:
        scan_id = self._scan(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        shown = run(["report", "show", scan_id, "--data-dir", str(tmp_path)])
        assert shown.exit_code == 1  # findings present
        assert "settings.py" in shown.stdout

    def test_reports_are_exported(self, tmp_path: Path) -> None:
        scan_id = self._scan(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        report_dir = tmp_path / "reports" / scan_id
        assert (report_dir / "index.html").exists()
        assert (report_dir / "report.json").exists()
        assert (report_dir / "metadata.json").exists()

    def test_exported_html_escapes_and_hides_the_secret(self, tmp_path: Path) -> None:
        scan_id = self._scan(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        html = (tmp_path / "reports" / scan_id / "index.html").read_text(encoding="utf-8")
        assert FAKE_SECRET not in html
        assert "does not prove the target is secure" in html

    def test_raw_engine_output_is_traceable(self, tmp_path: Path) -> None:
        scan_id = self._scan(tmp_path, {"settings.py": "x = 1\n"})
        raw_dir = tmp_path / "reports" / scan_id / "raw"
        assert raw_dir.exists()

    def test_terminal_and_report_agree_on_the_finding_count(self, tmp_path: Path) -> None:
        scan_id = self._scan(tmp_path, {"settings.py": f'TOKEN = "{FAKE_SECRET}"\n'})
        payload = json.loads((tmp_path / "reports" / scan_id / "report.json").read_text("utf-8"))
        terminal = run(["report", "show", scan_id, "--data-dir", str(tmp_path)])
        assert payload["summary"]["total"] == len(payload["findings"])
        assert str(payload["summary"]["total"]) in terminal.stdout


class TestEngineFailuresAreVisible:
    def test_skipped_engine_is_reported_in_the_terminal(self, tmp_path: Path) -> None:
        """An engine that could not run must appear, not vanish.

        Which reason is recorded depends on the machine: without pip-audit installed the
        engine is absent, and with it the consent gate applies. Both are a refusal to
        run, and asserting only "consent" made this test measure the environment — it
        passed where pip-audit happened to be installed and failed in CI.
        """
        root = make_project(tmp_path, {"requirements.txt": "Django==2.2.0\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "pip-audit",
                "--data-dir",
                str(tmp_path),
            ]
        )
        output = result.stdout.upper()

        assert "NOT RUN" in output
        assert "CONSENT" in output or "NOT FOUND" in output

    def test_dependency_check_needs_explicit_consent(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"requirements.txt": "Django==2.2.0\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "pip-audit",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        runs = {r["adapter_id"]: r for r in payload["tool_runs"]}
        assert runs["pip-audit"]["status"] == "not_run"
        assert payload["findings"] == [], "nothing may be reported without consent"

        # A limitation is recorded either way; the wording differs by why it did not run.
        limitations = " ".join(payload["scan"]["limitations"]).lower()
        assert "consent" in limitations or "not found" in limitations

    def test_no_runnable_engine_exits_three_not_one(self, tmp_path: Path) -> None:
        """Nothing ran because a dependency is absent: exit 3, not 1 and not 4.

        The contract distinguishes "install something" (3) from "the engine ran and
        failed" (4). A missing engine that reported 4 would send the user hunting for
        a bug instead of a package name.
        """
        root = make_project(tmp_path, {"requirements.txt": "Django==2.2.0\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "pip-audit",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 3, result.stdout

    def test_failed_scan_is_persisted_with_its_status(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"requirements.txt": "Django==2.2.0\n"})
        run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "pip-audit",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        scans = json.loads(
            run(["scan", "list", "--data-dir", str(tmp_path), "--format", "json"]).stdout
        )
        assert scans
        assert any(s["status"] in {"failed", "partial"} for s in scans)


class TestChecksFilter:
    def test_secrets_only_skips_the_sast_engine(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--checks",
                "secrets",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert {r["adapter_id"] for r in payload["tool_runs"]} == {"securion-secrets"}

    def test_dependencies_only_uses_the_sca_adapter(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--checks",
                "dependencies",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert {r["adapter_id"] for r in payload["tool_runs"]} == {"pip-audit"}

    def test_unknown_check_name_exits_two(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--checks",
                "sast,telepathy",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2
        assert "telepathy" in result.stdout


class TestOutputOptions:
    def test_no_color_emits_no_escapes(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "--no-color",
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert "\x1b[" not in result.stdout

    def test_quiet_suppresses_the_banner(self, tmp_path: Path) -> None:
        root = make_project(tmp_path, {"a.py": "x = 1\n"})
        result = run(
            [
                "--quiet",
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert "____" not in result.stdout


@pytest.mark.engine
class TestRealSastEngineThroughTheCli:
    def test_semgrep_scan_reports_locations(self, tmp_path: Path) -> None:
        from securion.adapters.semgrep import SemgrepAdapter

        if not SemgrepAdapter().check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        root = make_project(tmp_path, {"src/app.py": VULNERABLE.read_text(encoding="utf-8")})
        result = run(
            [
                "code",
                "scan",
                "--path",
                str(root),
                "--adapters",
                "semgrep",
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert payload["findings"]
        located = [f["code_location"] for f in payload["findings"]]
        assert all(loc and loc["file_path"] == "src/app.py" for loc in located)
        assert all(loc["start_line"] for loc in located)
        assert result.exit_code == 1
