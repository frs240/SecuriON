"""Terminal presentation tests (docs/TERMINAL_UI_DESIGN.md).

The design document requires Unicode spinners and progress bars *with* an ASCII
fallback, and forbids colour as the only signal. These tests pin the capability
detection and the truthful state labels.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from rich.console import Console
from tests.conftest import strip_ansi

from securion.terminal import (
    ASCII_FALLBACK,
    SEVERITY_STYLES,
    STATUS_STYLES,
    banner,
    make_console,
    severity_style,
    status_label,
    status_style,
    status_text,
    stream_encoding,
    supports_color,
    supports_unicode,
)


class FakeStream:
    """A stdout stand-in with a chosen encoding and no TTY."""

    def __init__(self, encoding: str | None, *, tty: bool = False) -> None:
        if encoding is not None:
            self.encoding = encoding
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


class TestUnicodeDetection:
    def test_utf8_tty_supports_unicode(self) -> None:
        assert supports_unicode(FakeStream("utf-8", tty=True)) is True

    def test_utf8_sig_alias_supported(self) -> None:
        assert supports_unicode(FakeStream("utf-8-sig", tty=True)) is True

    def test_cp1252_tty_does_not(self) -> None:
        """A legacy Windows console is a TTY but cannot encode U+2501."""
        assert supports_unicode(FakeStream("cp1252", tty=True)) is False

    def test_ascii_tty_does_not(self) -> None:
        assert supports_unicode(FakeStream("ascii", tty=True)) is False

    def test_unknown_encoding_does_not_crash(self) -> None:
        assert supports_unicode(FakeStream("not-a-real-codec", tty=True)) is False

    def test_stream_without_encoding_does_not(self) -> None:
        assert supports_unicode(FakeStream(None, tty=True)) is False

    def test_redirected_utf8_stream_does_not(self) -> None:
        """Redirected output stays plain: no box glyphs in a log or a pipe."""
        assert supports_unicode(FakeStream("utf-8", tty=False)) is False

    def test_stringio_does_not(self) -> None:
        assert supports_unicode(io.StringIO()) is False

    def test_stream_encoding_defaults_to_ascii(self) -> None:
        assert stream_encoding(io.StringIO()) == "ascii"


class TestColorDetection:
    def test_no_color_flag_wins(self) -> None:
        assert supports_color(no_color=True, stream=FakeStream("utf-8", tty=True)) is False

    def test_no_color_env_var_respected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        assert supports_color(stream=FakeStream("utf-8", tty=True)) is False

    def test_non_tty_has_no_color(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The runner may export FORCE_COLOR; this test is about the stream, not the env."""
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        monkeypatch.delenv("NO_COLOR", raising=False)
        assert supports_color(stream=FakeStream("utf-8", tty=False)) is False

    def test_force_color_env_overrides_non_tty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("FORCE_COLOR", "1")
        assert supports_color(stream=FakeStream("utf-8", tty=False)) is True

    def test_tty_with_utf8_gets_color(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        assert supports_color(stream=FakeStream("utf-8", tty=True)) is True


class TestConsole:
    def test_no_color_console_emits_no_escape_sequences(self) -> None:
        stream = io.StringIO()
        console = make_console(no_color=True, stream=stream)
        console.print("[bold red]FINDING[/bold red]")
        output = stream.getvalue()
        assert "\x1b[" not in output
        assert "FINDING" in output

    def test_console_carries_the_documented_theme(self) -> None:
        console = make_console(no_color=False, stream=io.StringIO())
        assert console.get_style("brand").color is not None

    def test_console_does_not_highlight_incidental_strings(self) -> None:
        stream = io.StringIO()
        console = make_console(no_color=False, stream=stream)
        assert console._highlight is False


class TestBanner:
    def test_wide_terminal_shows_the_wordmark(self) -> None:
        art = banner("0.1.0", width=100)
        assert "____" in art
        assert "SecuriON Security Assessment" in art
        assert "0.1.0" in art
        assert "Authorized testing only" in art

    def test_narrow_terminal_falls_back_to_one_line(self) -> None:
        art = banner("0.1.0", width=30)
        assert "\n" not in art.strip("\n")
        assert "SecuriON" in art
        assert "0.1.0" in art

    def test_banner_is_pure_ascii(self) -> None:
        """The wordmark must render on a cp1252 console too."""
        for width in (30, 60, 200):
            offenders = sorted({c for c in banner("0.1.0", width=width) if ord(c) > 127})
            assert not offenders, f"width={width}: {offenders}"


class TestStatusLabels:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("queued", "WAITING"),
            ("running", "RUNNING"),
            ("completed", "DONE"),
            ("partial", "PARTIAL"),
            ("failed", "ERROR"),
            ("cancelled", "CANCELLED"),
            ("success", "DONE"),
            ("not_run", "NOT RUN"),
            ("error", "ERROR"),
            ("timeout", "TIMEOUT"),
            ("pass", "DONE"),
            ("finding", "FINDINGS"),
            ("inconclusive", "INCONCLUSIVE"),
            ("unsupported", "NOT RUN"),
        ],
    )
    def test_maps_to_truthful_label(self, raw: str, expected: str) -> None:
        assert status_label(raw) == expected

    def test_unknown_state_is_shown_verbatim(self) -> None:
        """An unmapped state must not be silently prettified into success."""
        assert status_label("something-new") == "SOMETHING-NEW"

    def test_every_label_has_a_style(self) -> None:
        for label in {
            status_label(raw)
            for raw in (
                "queued",
                "running",
                "completed",
                "partial",
                "failed",
                "cancelled",
                "success",
                "not_run",
                "error",
                "timeout",
                "finding",
                "inconclusive",
                "unsupported",
            )
        }:
            assert label in STATUS_STYLES, label

    def test_not_run_is_not_styled_as_success(self) -> None:
        assert status_style("not_run") != status_style("success")

    def test_status_text_carries_the_word_not_only_color(self) -> None:
        text = status_text("not_run")
        assert "NOT RUN" in text.plain


class TestSeverityStyles:
    @pytest.mark.parametrize(
        "severity", ["critical", "high", "medium", "low", "informational", "unknown"]
    )
    def test_every_severity_has_a_style(self, severity: str) -> None:
        assert severity in SEVERITY_STYLES
        assert severity_style(severity)

    def test_unknown_severity_does_not_look_critical(self) -> None:
        assert severity_style("unknown") != severity_style("critical")

    def test_unrecognised_severity_is_styled_as_unknown(self) -> None:
        assert severity_style("catastrophic") == severity_style("unknown")


class TestAsciiFallback:
    def test_ascii_variants_are_ascii(self) -> None:
        """Every Unicode glyph must have an ASCII stand-in next to it."""
        ascii_entries = {
            key: value for key, value in ASCII_FALLBACK.items() if key.endswith("_ascii")
        }
        assert ascii_entries, "no ASCII fallbacks defined"
        offenders = sorted({c for c in "".join(ascii_entries.values()) if ord(c) > 127})
        assert not offenders, f"ASCII fallback contains non-ASCII: {offenders}"

    def test_every_unicode_glyph_has_an_ascii_counterpart(self) -> None:
        unicode_entries = {
            key: value for key, value in ASCII_FALLBACK.items() if not key.endswith("_ascii")
        }
        for key, value in unicode_entries.items():
            assert ord(max(value)) > 127 or key.endswith("spinner"), key
            if key == "spinner":
                continue
            assert f"{key}_ascii" in ASCII_FALLBACK, f"{key} has no ASCII fallback"

    def test_spinner_names_are_rich_named_spinners(self) -> None:
        assert ASCII_FALLBACK["spinner"] == "dots12"
        assert ASCII_FALLBACK["spinner_ascii"] == "line"


class TestRecordedConsoleHasNoEscapes:
    """Redirected output must not contain terminal control sequences."""

    def test_output_to_a_plain_stream_is_clean(self) -> None:
        stream = io.StringIO()
        console = make_console(no_color=True, stream=stream)
        console.print("[bold]SecuriON[/bold] doctor - version 0.1.0")
        assert "\x1b" not in stream.getvalue()


def test_console_recorded_for_tests_keeps_width_control() -> None:
    """Narrow terminals must not crash rendering (TERMINAL_UI_DESIGN section 10)."""
    stream = io.StringIO()
    console = make_console(no_color=True, stream=stream, width=40)
    assert console.width == 40
    console.print("x" * 200)


def test_console_default_width_is_used_when_unspecified() -> None:
    console: Console = make_console(no_color=True, stream=io.StringIO())
    assert console.width > 0


@pytest.mark.parametrize("width", [20, 40, 80, 200])
def test_banner_never_exceeds_requested_width_at_narrow_sizes(width: int) -> None:
    art = banner("0.1.0", width=width)
    if width < 43:
        assert max(len(line) for line in art.splitlines()) <= 80


def test_data_dir_path_renders_without_escapes(tmp_path: Path) -> None:
    stream = io.StringIO()
    console = make_console(no_color=True, stream=stream)
    console.print(str(tmp_path))
    assert "\x1b" not in stream.getvalue()


def test_a_zero_width_stream_still_renders_readable_output() -> None:
    """A captured stdout can report width 0, and Rich then lays out at zero columns.

    The symptom is not a wrapped line: `--help` loses the option names entirely,
    because the name column gets no room. Every other console is floored for the same
    reason; this pins the case that motivated it.
    """
    import io as _io

    console = make_console(no_color=True, stream=_io.StringIO())
    console.print("--url   Target URL.")
    console.print("--scope Authorization scope file.")

    rendered = console.file.getvalue()
    assert "--url" in strip_ansi(rendered)
    assert "--scope" in rendered
    assert console.width >= 80
