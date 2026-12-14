"""Help text must stay readable on a narrow terminal.

CI runs on a small Linux terminal and every `--help` assertion failed there while
passing on Windows: at 40 columns Rich truncates the option-name column, so `--url`
renders as `--u…`. A user on a narrow terminal — a split pane, a phone SSH session —
sees the same thing, so this is a product bug the tests found, not a test problem.

The fix is the renderer's behaviour, so the assertions are about what a user reads:
the long option names must survive, and they must still be findable as plain text.
"""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest
from tests.conftest import strip_ansi
from typer.testing import CliRunner

from securion.main import app

runner = CliRunner()


def help_output(args: list[str], *, columns: int) -> str:
    """Help text with styling removed.

    GitHub Actions sets `FORCE_COLOR`, and Rich then wraps the styling inside an option
    name, so a raw `in` test fails while the text a user reads is correct.
    """
    with patch.dict(os.environ, {"COLUMNS": str(columns)}):
        result = runner.invoke(app, args)
    assert result.exit_code == 0, result.stdout
    return strip_ansi(result.stdout)


class TestNarrowTerminal:
    @pytest.mark.parametrize("columns", [40, 60, 80, 120])
    def test_option_names_survive_every_width(self, columns: int) -> None:
        """The exact failure CI reported: `--url` rendered as `--u…` at 40 columns."""
        output = help_output(["web", "scan", "--help"], columns=columns)

        for option in ("--url", "--scope", "--profile", "--tls"):
            assert option in output, f"{option} missing at {columns} columns"

    @pytest.mark.parametrize("columns", [40, 80])
    def test_mobile_options_survive(self, columns: int) -> None:
        output = help_output(["mobile", "scan", "--help"], columns=columns)

        assert "--apk" in output
        assert "--data-dir" in output

    def test_android_source_options_survive(self) -> None:
        output = help_output(["mobile", "source", "--help"], columns=40)

        assert "--path" in output

    def test_the_root_help_still_lists_commands_at_any_width(self) -> None:
        output = help_output(["--help"], columns=40)

        assert "doctor" in output
        assert "engines" in output

    def test_narrow_output_is_ascii_when_the_terminal_cannot_render_unicode(self) -> None:
        """A truncated line is ugly; mojibake in a cp1252 console is unreadable.

        The suite runs with a captured (non-TTY) stdout, so `configure_typer_boxes`
        selects the ASCII path and the output must encode cleanly as cp1252.
        """
        output = help_output(["web", "scan", "--help"], columns=40)

        output.encode("cp1252")
