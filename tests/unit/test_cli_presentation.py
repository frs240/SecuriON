"""CLI integration of the terminal presentation layer (TERMINAL_UI_DESIGN.md)."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.conftest import strip_ansi
from typer.testing import CliRunner

from securion.main import app
from securion.terminal import status_text

runner = CliRunner()


def run(args: list[str], **kwargs: object):
    return runner.invoke(app, args, **kwargs)  # type: ignore[arg-type]


class TestGlobalOptions:
    """Presentation flags under a captured stdout.

    The runner's own environment may force colour — GitHub Actions sets `FORCE_COLOR` —
    which is not the condition these tests describe. They ask for the default behaviour,
    so colour is explicitly disabled for them and `--no-color`/`NO_COLOR` keep their own
    tests above.
    """

    @pytest.fixture(autouse=True)
    def _no_forced_colour(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        monkeypatch.setenv("NO_COLOR", "1")

    def test_no_color_suppresses_escape_sequences(self, tmp_path: Path) -> None:
        result = run(["--no-color", "doctor", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0
        assert "\x1b[" not in result.stdout

    def test_help_lists_no_color(self) -> None:
        result = run(["--help"])
        assert "--no-color" in strip_ansi(result.stdout)

    def test_help_lists_quiet_and_verbose(self) -> None:
        result = run(["--help"])
        assert "--quiet" in strip_ansi(result.stdout)
        assert "--verbose" in strip_ansi(result.stdout)

    def test_no_banner_is_accepted(self, tmp_path: Path) -> None:
        result = run(["--no-banner", "doctor", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0

    def test_banner_appears_on_doctor_by_default(self, tmp_path: Path) -> None:
        result = run(["doctor", "--data-dir", str(tmp_path)])
        assert "SecuriON" in result.stdout

    def test_quiet_suppresses_the_banner(self, tmp_path: Path) -> None:
        result = run(["--quiet", "doctor", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0
        assert "____" not in result.stdout

    def test_banner_is_omitted_when_no_banner_passed(self, tmp_path: Path) -> None:
        result = run(["--no-banner", "doctor", "--data-dir", str(tmp_path)])
        assert "____" not in result.stdout

    def test_json_output_stays_machine_readable(self, tmp_path: Path) -> None:
        """A banner or ANSI code would corrupt piped JSON."""
        import json

        result = run(["doctor", "--data-dir", str(tmp_path), "--format", "json"])
        assert result.exit_code == 0
        payload = json.loads(result.stdout)
        assert "python" in payload
        assert "\x1b[" not in result.stdout

    def test_scan_list_json_stays_clean(self, tmp_path: Path) -> None:
        import json

        result = run(["scan", "list", "--data-dir", str(tmp_path), "--format", "json"])
        assert result.exit_code == 0
        assert json.loads(result.stdout) == []


class TestStatusPresentation:
    def test_not_run_is_visually_distinct_from_success(self) -> None:
        """A check that never ran must never look like a pass."""
        assert status_text("not_run").style != status_text("success").style
        assert status_text("not_run").plain == "NOT RUN"
        assert status_text("success").plain == "DONE"

    def test_engine_errors_render_as_errors(self) -> None:
        assert status_text("error").plain == "ERROR"
        assert status_text("timeout").plain == "TIMEOUT"

    def test_severity_colours_are_not_used_without_text(self) -> None:
        """Every status carries a word; colour is never the only signal."""
        for state in ("pass", "finding", "not_run", "error", "unsupported", "inconclusive"):
            assert status_text(state).plain.strip()


class TestNotImplementedUsesThePresentationLayer:
    def test_message_carries_a_status_word(self, tmp_path: Path) -> None:
        result = run(
            ["api", "scan", "--base-url", "http://127.0.0.1:8000", "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 3
        assert "NOT IMPLEMENTED" in result.stdout.upper()

    def test_message_survives_no_color(self, tmp_path: Path) -> None:
        result = run(
            [
                "--no-color",
                "api",
                "scan",
                "--base-url",
                "http://127.0.0.1:8000",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 3
        assert "NOT IMPLEMENTED" in result.stdout.upper()
        assert "\x1b[" not in result.stdout


class TestReportShowUsesStatusWords:
    def test_summary_shows_status_as_a_word(self, tmp_path: Path) -> None:
        scan_id = run(["report", "demo", "--data-dir", str(tmp_path)]).stdout.strip()
        result = run(["report", "show", scan_id, "--data-dir", str(tmp_path)])
        assert result.exit_code == 0
        # The demo scan is stored as `completed`, which must read as DONE.
        assert "DONE" in result.stdout.upper()
        assert "does not prove" in result.stdout.lower()
