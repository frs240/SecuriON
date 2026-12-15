"""CLI behaviour tests (CLI_UX_SPEC.md section 11, IMPLEMENTATION_PLAN Phase 1)."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from securion.interactive import MENU_ENTRIES, render_menu
from securion.main import app

runner = CliRunner()

ROOT = Path(__file__).resolve().parents[2]


def _console_script_target() -> str:
    """The `securion` entry point exactly as `pip install` will read it."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return project["scripts"]["securion"]


VALID_SCOPE: dict[str, Any] = {
    "authorization": {
        "acknowledged": True,
        "owner": "Lab owner",
        "purpose": "Authorized lab assessment",
        "expires_at": "2099-12-31T23:59:00Z",
    },
    "targets": [{"scheme": "http", "host": "127.0.0.1", "ports": [8000], "path_prefixes": ["/"]}],
    "exclusions": {"hosts": [], "paths": []},
    "limits": {"max_requests": 100, "max_concurrency": 1, "requests_per_second": 1},
}


def write_yaml(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return path


class TestBasicCommands:
    def test_help_exits_zero(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0

    def test_help_documents_exit_codes(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert "Exit codes" in result.stdout

    def test_version_prints_version(self) -> None:
        from securion import __version__

        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.stdout

    def test_unknown_command_exits_two(self) -> None:
        result = runner.invoke(app, ["definitely-not-a-command"])
        assert result.exit_code == 2


class TestPackaging:
    """V2.1 §2: the package must be usable once installed, not just from a checkout."""

    def test_module_is_runnable_with_python_dash_m(self) -> None:
        import subprocess
        import sys

        completed = subprocess.run(
            [sys.executable, "-m", "securion", "--version"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

        assert completed.returncode == 0, completed.stderr
        assert "securion" in completed.stdout.lower()

    def test_console_script_target_resolves(self) -> None:
        """The declared target must import and be callable."""
        from importlib import import_module

        module_name, _, attribute = _console_script_target().partition(":")
        module = import_module(module_name)
        assert callable(getattr(module, attribute))

    def test_the_console_script_goes_through_the_exit_code_wrapper(self) -> None:
        """`[project.scripts]` must point at `securion.cli:main`, not at the Typer app.

        pip's console script calls `sys.exit(target())`, so the target's return value is
        the process exit code. Pointing it at `securion.main:app` — the bare Typer
        object, which returns `None` — discarded the documented contract: a usage error
        became 1 instead of 2, and an internal error became 1 instead of 6. `python -m
        securion` goes through `cli.main` and got both right, so the two ways of
        launching the same tool disagreed.
        """
        assert _console_script_target() == "securion.cli:main"

    def test_the_declared_target_returns_a_documented_exit_code(self) -> None:
        """Calling the declared target the way pip does must yield an int, not None."""
        from importlib import import_module

        module_name, _, attribute = _console_script_target().partition(":")
        target = getattr(import_module(module_name), attribute)

        assert target(["definitely-not-a-command"]) == 2

    def test_rule_packs_ship_inside_the_package(self) -> None:
        """A wheel contains only the package directory; a rule pack outside it is lost,
        and SAST would report NOT_RUN with "rule pack not found" on every install."""
        from securion.adapters.android_source import DEFAULT_RULE_PACK as android_pack
        from securion.adapters.semgrep import DEFAULT_RULE_PACK as python_pack

        for pack in (python_pack, android_pack):
            assert pack.is_file(), pack
            assert "rules" in pack.parts

    def test_rule_packs_are_parsed_at_import(self) -> None:
        import yaml

        from securion.adapters.semgrep import DEFAULT_RULE_PACK

        document = yaml.safe_load(DEFAULT_RULE_PACK.read_text(encoding="utf-8"))
        assert document["rules"], "the Python rule pack must not be empty"


class TestDoctor:
    def test_doctor_runs_without_optional_tools(self, tmp_path: Path) -> None:
        """Absent external engines must be reported, never fatal (PRD FR-02)."""
        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0, result.stdout

    def test_doctor_reports_python_and_os(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path)])
        assert "Python" in result.stdout
        assert "Platform" in result.stdout or "OS" in result.stdout

    def test_doctor_flags_absent_engines_as_not_available(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path)])
        lowered = result.stdout.lower()
        assert "zap" in lowered
        assert "not" in lowered

    def test_doctor_reports_database_health(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path)])
        assert "database" in result.stdout.lower()

    def test_doctor_json_format_is_machine_readable(self, tmp_path: Path) -> None:
        import json

        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        assert result.exit_code == 0
        payload = json.loads(result.stdout)
        assert "python" in payload
        assert "adapters" in payload


class TestConfigValidate:
    def test_valid_config_exits_zero(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("logging:\n  level: DEBUG\n", encoding="utf-8")
        result = runner.invoke(app, ["config", "validate", "--file", str(path)])
        assert result.exit_code == 0

    def test_invalid_config_exits_two_with_reason(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("typo_key: 1\n", encoding="utf-8")
        result = runner.invoke(app, ["config", "validate", "--file", str(path)])
        assert result.exit_code == 2
        assert "typo_key" in result.stdout

    def test_plaintext_secret_rejected_with_guidance(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("zap:\n  api_key: SUPERSECRET\n", encoding="utf-8")
        result = runner.invoke(app, ["config", "validate", "--file", str(path)])
        assert result.exit_code == 2
        assert "plaintext" in result.stdout.lower()


class TestScopeValidate:
    def test_valid_scope_exits_zero(self, tmp_path: Path) -> None:
        path = write_yaml(tmp_path / "scope.yaml", VALID_SCOPE)
        result = runner.invoke(app, ["scope", "validate", "--file", str(path)])
        assert result.exit_code == 0

    def test_missing_authorization_exits_two(self, tmp_path: Path) -> None:
        payload = dict(VALID_SCOPE)
        payload.pop("authorization")
        path = write_yaml(tmp_path / "scope.yaml", payload)
        result = runner.invoke(app, ["scope", "validate", "--file", str(path)])
        assert result.exit_code == 2

    def test_contradictory_scope_exits_two(self, tmp_path: Path) -> None:
        payload = dict(VALID_SCOPE)
        payload["exclusions"] = {"hosts": ["127.0.0.1"], "paths": []}
        path = write_yaml(tmp_path / "scope.yaml", payload)
        result = runner.invoke(app, ["scope", "validate", "--file", str(path)])
        assert result.exit_code == 2

    def test_nonexistent_scope_file_exits_two(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scope", "validate", "--file", str(tmp_path / "absent.yaml")])
        assert result.exit_code == 2


class TestDemoScanAndReports:
    def _demo(self, tmp_path: Path) -> str:
        result = runner.invoke(app, ["report", "demo", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0, result.stdout
        return result.stdout.strip().splitlines()[0]

    def test_demo_creates_scan_and_reports(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["report", "demo", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0
        assert list((tmp_path / "reports").rglob("index.html"))
        assert list((tmp_path / "reports").rglob("report.json"))

    def test_scan_list_empty_exits_zero(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", "list", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0

    def test_scan_list_shows_created_scan(self, tmp_path: Path) -> None:
        scan_id = self._demo(tmp_path)
        result = runner.invoke(app, ["scan", "list", "--data-dir", str(tmp_path)])
        assert scan_id in result.stdout

    def test_report_show_unknown_scan_exits_two(self, tmp_path: Path) -> None:
        result = runner.invoke(
            app,
            ["report", "show", "00000000-0000-0000-0000-000000000000", "--data-dir", str(tmp_path)],
        )
        assert result.exit_code == 2

    def test_report_show_displays_locations_and_status(self, tmp_path: Path) -> None:
        scan_id = self._demo(tmp_path)
        result = runner.invoke(app, ["report", "show", scan_id, "--data-dir", str(tmp_path)])
        assert result.exit_code == 0
        assert scan_id in result.stdout
        assert "does not prove" in result.stdout.lower()

    def test_report_export_json_matches_stored_scan(self, tmp_path: Path) -> None:
        import json

        scan_id = self._demo(tmp_path)
        out = tmp_path / "out"
        result = runner.invoke(
            app,
            [
                "report",
                "export",
                scan_id,
                "--format",
                "json",
                "--out",
                str(out),
                "--data-dir",
                str(tmp_path),
            ],
        )
        assert result.exit_code == 0, result.stdout
        payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
        assert payload["scan"]["scan_id"] == scan_id

    def test_report_export_html(self, tmp_path: Path) -> None:
        scan_id = self._demo(tmp_path)
        out = tmp_path / "out"
        result = runner.invoke(
            app,
            [
                "report",
                "export",
                scan_id,
                "--format",
                "html",
                "--out",
                str(out),
                "--data-dir",
                str(tmp_path),
            ],
        )
        assert result.exit_code == 0, result.stdout
        assert "does not prove the target is secure" in (out / "index.html").read_text(
            encoding="utf-8"
        )


class TestReportCompare:
    """`report compare` compares two stored scans; it never re-runs either."""

    def _scan_with_finding(self, tmp_path: Path, rule: str, line: int = 1) -> str:
        from securion.models import CodeLocation, Finding, Scan, ScanStatus, TargetType
        from securion.services import reports as reports_service

        db = reports_service.open_database(tmp_path)
        try:
            scan = Scan(
                target_type=TargetType.CODEBASE,
                target_display="./repo",
                profile="static",
                status=ScanStatus.COMPLETED,
            )
            repo = reports_service.ScanRepository(db)
            repo.save_scan(scan)
            repo.save_findings(
                scan.scan_id,
                [
                    Finding(
                        scan_id=scan.scan_id,
                        title=f"{rule} at app.py:{line}",
                        category="injection",
                        asset_id="app.py",
                        source_rule_id=rule,
                        source_adapter="semgrep",
                        code_location=CodeLocation(file_path="app.py", start_line=line),
                    )
                ],
            )
        finally:
            db.close()
        return scan.scan_id

    def test_compare_reports_a_new_finding(self, tmp_path: Path) -> None:
        baseline = self._scan_with_finding(tmp_path, "rule.a")
        current = self._scan_with_finding(tmp_path, "rule.b")

        result = runner.invoke(
            app,
            ["report", "compare", baseline, current, "--data-dir", str(tmp_path)],
        )

        assert result.exit_code == 1, result.stdout
        assert "rule.b" in result.stdout

    def test_compare_with_no_new_finding_exits_zero(self, tmp_path: Path) -> None:
        baseline = self._scan_with_finding(tmp_path, "rule.a")
        current = self._scan_with_finding(tmp_path, "rule.a")

        result = runner.invoke(
            app,
            ["report", "compare", baseline, current, "--data-dir", str(tmp_path)],
        )

        assert result.exit_code == 0, result.stdout

    def test_compare_unknown_scan_exits_two(self, tmp_path: Path) -> None:
        baseline = self._scan_with_finding(tmp_path, "rule.a")
        result = runner.invoke(
            app,
            [
                "report",
                "compare",
                baseline,
                "00000000-0000-0000-0000-000000000000",
                "--data-dir",
                str(tmp_path),
            ],
        )

        assert result.exit_code == 2

    def test_compare_json_carries_counts_and_limitations(self, tmp_path: Path) -> None:
        import json as _json

        baseline = self._scan_with_finding(tmp_path, "rule.a")
        current = self._scan_with_finding(tmp_path, "rule.b")

        result = runner.invoke(
            app,
            [
                "report",
                "compare",
                baseline,
                current,
                "--format",
                "json",
                "--data-dir",
                str(tmp_path),
            ],
        )

        payload = _json.loads(result.stdout)
        assert payload["counts"]["added"] == 1
        assert payload["counts"]["resolved"] == 1
        assert payload["limitations"], "a delta must state how to read it"

    def test_compare_writes_a_report_when_asked(self, tmp_path: Path) -> None:
        import json as _json

        baseline = self._scan_with_finding(tmp_path, "rule.a")
        current = self._scan_with_finding(tmp_path, "rule.a")
        out = tmp_path / "delta"

        result = runner.invoke(
            app,
            [
                "report",
                "compare",
                baseline,
                current,
                "--out",
                str(out),
                "--data-dir",
                str(tmp_path),
            ],
        )

        assert result.exit_code == 0, result.stdout
        payload = _json.loads((out / "comparison.json").read_text(encoding="utf-8"))
        assert payload["baseline"]["scan_id"] == baseline
        assert payload["current"]["scan_id"] == current

    def test_engine_that_did_not_finish_is_named_with_its_status(self, tmp_path: Path) -> None:
        """`partial` is not `not_run`; the warning says which, so it is not misleading."""
        from securion.models import Scan, ScanStatus, TargetType, ToolRun, ToolRunStatus
        from securion.services import reports as reports_service

        def store(status: ToolRunStatus) -> str:
            db = reports_service.open_database(tmp_path)
            try:
                scan = Scan(
                    target_type=TargetType.CODEBASE,
                    target_display="./repo",
                    profile="static",
                    status=ScanStatus.PARTIAL,
                )
                repo = reports_service.ScanRepository(db)
                repo.save_scan(scan)
                repo.save_tool_runs(
                    [
                        ToolRun(
                            scan_id=scan.scan_id,
                            adapter_id="zap",
                            tool_name="OWASP ZAP",
                            tool_version="2.17.1",
                            status=status,
                        )
                    ]
                )
            finally:
                db.close()
            return scan.scan_id

        baseline = store(ToolRunStatus.PARTIAL)
        current = store(ToolRunStatus.SUCCESS)

        result = runner.invoke(
            app,
            ["report", "compare", baseline, current, "--data-dir", str(tmp_path)],
        )

        assert "zap (partial)" in result.stdout


class TestNotImplementedCommands:
    """Phase 1 must never pretend to scan (AGENTS.md Phase 1 scope)."""

    @pytest.mark.parametrize(
        "args",
        [
            ["api", "scan", "--base-url", "http://127.0.0.1:8000"],
            ["mobile", "runtime", "--package", "com.example.app"],
        ],
    )
    def test_assessment_commands_report_not_implemented(
        self, args: list[str], tmp_path: Path
    ) -> None:
        result = runner.invoke(app, [*args, "--data-dir", str(tmp_path)])
        assert result.exit_code == 3
        assert "not implemented" in result.stdout.lower()

    def test_mobile_source_left_the_not_implemented_set_in_phase_four(self, tmp_path: Path) -> None:
        """`mobile source` now runs the Java/Kotlin rules. Pointed at an empty
        directory it must not hang: it reports NOT RUN because no scannable source
        files were found, which is a different outcome from NOT IMPLEMENTED."""
        result = runner.invoke(
            app, ["mobile", "source", "--path", str(tmp_path), "--data-dir", str(tmp_path)]
        )
        assert "not implemented" not in result.stdout.lower()

    def test_mobile_scan_left_the_not_implemented_set_in_phase_four(self, tmp_path: Path) -> None:
        """Documented here so the earlier contract stays traceable: the command now
        validates its input rather than reporting NOT IMPLEMENTED."""
        result = runner.invoke(
            app, ["mobile", "scan", "--apk", "./app.apk", "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 2
        assert "not implemented" not in result.stdout.lower()

    def test_code_scan_left_the_not_implemented_set_in_phase_two(self, tmp_path: Path) -> None:
        """Documented here so the Phase 1 contract stays traceable."""
        project = tmp_path / "project"
        project.mkdir()
        (project / "a.py").write_text("x = 1\n", encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "code",
                "scan",
                "--path",
                str(project),
                "--adapters",
                "securion-secrets",
                "--data-dir",
                str(tmp_path),
            ],
        )
        assert result.exit_code in {0, 1}, result.stdout
        assert "not implemented" not in result.stdout.lower()

    def test_web_scan_left_the_not_implemented_set_in_phase_three(self, tmp_path: Path) -> None:
        """Documented here so the Phase 1 contract stays traceable: the command now
        requires a scope file rather than reporting NOT IMPLEMENTED."""
        result = runner.invoke(
            app, ["web", "scan", "--url", "http://127.0.0.1:8000", "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 2
        assert "scope" in result.stdout.lower()
        assert "not implemented" not in result.stdout.lower()

    def test_not_implemented_message_names_the_phase(self, tmp_path: Path) -> None:
        result = runner.invoke(
            app, ["api", "scan", "--base-url", "http://127.0.0.1:8000", "--data-dir", str(tmp_path)]
        )
        assert "phase" in result.stdout.lower()


class TestInteractiveMenu:
    def test_menu_has_exactly_two_assessment_choices(self) -> None:
        assert len(MENU_ENTRIES) == 3
        keys = [entry.key for entry in MENU_ENTRIES]
        assert keys == ["1", "2", "0"]

    def test_menu_labels_match_specification(self) -> None:
        labels = [entry.label for entry in MENU_ENTRIES]
        assert labels == [
            "Web Application Pentest",
            "Mobile Application Pentest",
            "Exit",
        ]

    def test_menu_omits_forbidden_top_level_entries(self) -> None:
        text = render_menu()
        for forbidden in ("API", "Source-code", "Dependency", "Secrets", "History", "Doctor"):
            assert forbidden not in text

    def test_no_args_without_tty_prints_help(self) -> None:
        """CI must never hang on a prompt (CLI_UX_SPEC section 11)."""
        result = runner.invoke(app, [])
        assert "Usage" in result.stdout or "Exit codes" in result.stdout

    def test_no_args_without_tty_does_not_prompt(self) -> None:
        """Help text may list the menu, but must not wait for input."""
        result = runner.invoke(app, [])
        assert "Select" not in result.stdout
        assert result.exit_code == 0


class TestExitCodeContract:
    def test_findings_are_reported_with_their_own_exit_code(self, tmp_path: Path) -> None:
        """Exit code 1 signals findings; it is never conflated with an error."""
        from securion.core.exit_codes import ExitCode

        assert ExitCode.OK == 0
        assert ExitCode.FINDINGS == 1
        assert ExitCode.INVALID_INPUT == 2
        assert ExitCode.MISSING_DEPENDENCY == 3
        assert ExitCode.ENGINE_ERROR == 4
        assert ExitCode.CANCELLED == 5
        assert ExitCode.INTERNAL_ERROR == 6


class TestTerminalOutputIsPortable:
    """The legacy Windows console encodes to cp1252, where non-ASCII punctuation
    renders as mojibake. Terminal-facing output therefore stays ASCII."""

    @pytest.mark.parametrize(
        "args",
        [
            ["--help"],
            ["--version"],
            ["doctor"],
            [],
        ],
    )
    def test_output_is_ascii(self, args: list[str], tmp_path: Path) -> None:
        argv = [*args, "--data-dir", str(tmp_path)] if args == ["doctor"] else args
        result = runner.invoke(app, argv)
        offenders = sorted({c for c in result.stdout if ord(c) > 127})
        assert not offenders, f"non-ASCII characters in output: {offenders}"

    def test_menu_render_is_ascii(self) -> None:
        offenders = sorted({c for c in render_menu() if ord(c) > 127})
        assert not offenders, f"non-ASCII characters in menu: {offenders}"


class TestDoctorReflectsTheRealAdapters:
    """Phase 2 wired adapters up. `doctor` must stop claiming none exist."""

    def test_doctor_no_longer_claims_no_adapter_is_implemented(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path)])
        lowered = result.stdout.lower()
        assert "no adapter implemented yet" not in lowered
        assert "no scanner adapters are implemented" not in lowered

    def test_implemented_adapters_are_marked_implemented_in_json(self, tmp_path: Path) -> None:
        import json as _json

        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        payload = _json.loads(result.stdout)
        by_id = {a["adapter_id"]: a for a in payload["adapters"]}
        for adapter_id in (
            "semgrep",
            "securion-secrets",
            "pip-audit",
            "securion-android-manifest",
            "securion-android-source",
            "securion-web-passive",
            "mobsf",
            "zap",
        ):
            assert by_id[adapter_id]["implemented"] is True, adapter_id

    def test_doctor_lists_each_engine_once(self, tmp_path: Path) -> None:
        """An adapter that is registered must not also appear as a planned tool.

        ZAP appeared twice — once from the registry and once from the planned list —
        reporting both NOT AVAILABLE and NOT IMPLEMENTED for the same engine.
        """
        import json as _json

        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        payload = _json.loads(result.stdout)
        ids = [a["adapter_id"] for a in payload["adapters"]]
        assert len(ids) == len(set(ids)), ids

    def test_mobsf_availability_reports_a_reason_when_no_server_runs(self, tmp_path: Path) -> None:
        """MobSF needs a server; when one is not running, doctor says why."""
        import json as _json

        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        payload = _json.loads(result.stdout)
        mobsf = next(a for a in payload["adapters"] if a["adapter_id"] == "mobsf")
        if not mobsf["available"]:
            assert mobsf["detail"], "an unavailable engine must carry a reason"
            assert mobsf["requires_network"] is True

    def test_semgrep_is_reported_available_when_installed(self, tmp_path: Path) -> None:
        import json as _json

        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        payload = _json.loads(result.stdout)
        semgrep = next(a for a in payload["adapters"] if a["adapter_id"] == "semgrep")
        if semgrep["available"]:
            assert "semgrep" in semgrep["detail"].lower()

    def test_gitleaks_is_no_longer_listed_as_a_planned_adapter(self, tmp_path: Path) -> None:
        """ADR-016 chose a built-in scanner instead."""
        import json as _json

        result = runner.invoke(app, ["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        payload = _json.loads(result.stdout)
        ids = {a["adapter_id"] for a in payload["adapters"]}
        assert "gitleaks" not in ids
        assert "securion-secrets" in ids
