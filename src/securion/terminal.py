"""Terminal presentation: capability detection, theme, status labels, banner.

Presentation code receives structured state from the orchestrator and never
decides whether a scan succeeded (TERMINAL_UI_DESIGN.md section 11). Colours are
used alongside a readable word, never instead of one (section 10).
"""

from __future__ import annotations

import codecs
import os
import shutil
import sys
from typing import Any, TextIO

from rich import box
from rich.box import Box
from rich.console import Console
from rich.panel import Panel as _RICH_PANEL
from rich.text import Text
from rich.theme import Theme

#: Rich style names from TERMINAL_UI_DESIGN.md section 2.
THEME = Theme(
    {
        "brand": "bold cyan",
        "secondary": "bright_blue",
        "success": "bold green",
        "warning": "bold yellow",
        "danger": "bold red",
        "muted": "dim",
        "sev.critical": "bold white on red",
        "sev.high": "bold red",
        "sev.medium": "bold yellow",
        "sev.low": "bold cyan",
        "sev.informational": "dim",
        "sev.unknown": "dim",
        "state.waiting": "dim",
        "state.running": "bold cyan",
        "state.done": "bold green",
        "state.partial": "bold yellow",
        "state.findings": "bold yellow",
        "state.skipped": "dim",
        "state.not_run": "dim",
        "state.error": "bold red",
        "state.timeout": "bold red",
        "state.cancelled": "bold yellow",
        "state.inconclusive": "bold yellow",
        "state.unsupported": "dim",
    }
)

#: Severity -> Rich style. Literal styles rather than theme names, so rendering
#: works on any Console, including one built without SecuriON's theme.
SEVERITY_STYLES: dict[str, str] = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "bold yellow",
    "low": "bold cyan",
    "informational": "dim",
    "unknown": "dim",
}

#: Displayed state label -> Rich style. Labels are words, not colours.
STATUS_STYLES: dict[str, str] = {
    "WAITING": "dim",
    "RUNNING": "bold cyan",
    "DONE": "bold green",
    "PARTIAL": "bold yellow",
    "FINDINGS": "bold yellow",
    "SKIPPED": "dim",
    "NOT RUN": "dim",
    "ERROR": "bold red",
    "TIMEOUT": "bold red",
    "CANCELLED": "bold yellow",
    "INCONCLUSIVE": "bold yellow",
}

#: Raw engine/scan state -> displayed label. Never maps a failure onto success.
_STATE_LABELS: dict[str, str] = {
    # scan lifecycle
    "queued": "WAITING",
    "running": "RUNNING",
    "completed": "DONE",
    "partial": "PARTIAL",
    "failed": "ERROR",
    "cancelled": "CANCELLED",
    # tool run status
    "success": "DONE",
    "not_run": "NOT RUN",
    "error": "ERROR",
    "timeout": "TIMEOUT",
    # execution status
    "pass": "DONE",
    "finding": "FINDINGS",
    "inconclusive": "INCONCLUSIVE",
    # `unsupported` means the capability does not exist for this target, which is
    # a skipped check rather than a failure, so it reads as NOT RUN.
    "unsupported": "NOT RUN",
    "skipped": "SKIPPED",
}

#: Unicode with ASCII fallbacks (TERMINAL_UI_DESIGN.md sections 6.2, 10).
ASCII_FALLBACK: dict[str, str] = {
    "spinner": "dots12",
    "spinner_ascii": "line",
    "bar_complete": "━",
    "bar_complete_ascii": "=",
    "bar_partial": "╸",
    "bar_partial_ascii": "-",
    "tick": "✓",
    "tick_ascii": "[OK]",
    "cross": "✗",
    "cross_ascii": "[X]",
    "warning": "⚠",
    "warning_ascii": "[!]",
    "arrow": "→",
    "arrow_ascii": "->",
}


def stream_encoding(stream: Any) -> str:
    """Best-effort encoding name for a stream, defaulting to ASCII."""
    encoding = getattr(stream, "encoding", None)
    return encoding or "ascii"


def supports_unicode(stream: Any) -> bool:
    """True when the stream can *render* the spinner and box-drawing glyphs.

    Two conditions, both required: the stream is an interactive terminal, and its
    encoding can represent the glyphs. A redirected stream gets ASCII output so
    logs and pipes carry no terminal-specific characters
    (TERMINAL_UI_DESIGN.md sections 6.1 and 10). A Windows legacy console is a TTY
    but encodes to cp1252, which turns U+2501 into mojibake, so the encoding check
    still matters there.
    """
    if not bool(getattr(stream, "isatty", lambda: False)()):
        return False
    encoding = stream_encoding(stream)
    try:
        codecs.lookup(encoding)
    except LookupError:
        return False
    try:
        "".join(ASCII_FALLBACK[k] for k in ("bar_complete", "tick")).encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def supports_color(*, no_color: bool = False, stream: Any = None) -> bool:
    """Resolve colour support from the flag, then ``NO_COLOR``/``FORCE_COLOR``, then TTY."""
    if no_color:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    target = stream if stream is not None else sys.stdout
    return bool(getattr(target, "isatty", lambda: False)())


def make_console(
    *,
    no_color: bool = False,
    stream: TextIO | None = None,
    width: int | None = None,
) -> Console:
    """Build a themed console.

    ``force_terminal`` is passed explicitly because Rich disables colour for a
    non-TTY stream on its own, which would silently ignore an explicit
    ``FORCE_COLOR`` request. Redirected output still gets no escape codes unless
    the user asked for them (TERMINAL_UI_DESIGN.md section 6.1).
    """
    target = stream if stream is not None else sys.stdout
    use_color = supports_color(no_color=no_color, stream=target)
    # An explicit width is honoured exactly: a caller that asks for 40 is testing the
    # narrow case on purpose. Only a detected width is floored, because Rich reads it
    # from the standard streams — pipes of an unknown size on a CI runner — and a very
    # small answer loses whole words rather than moving a line break. `width` alone is
    # not enough: `Console.width` returns the stored value only when a height is stored
    # alongside it, so both are set.
    console = Console(
        theme=THEME,
        file=target,
        width=width,
        no_color=not use_color,
        force_terminal=use_color,
        highlight=False,
        soft_wrap=False,
    )
    if width is None and console.size.width < _MIN_RENDER_WIDTH:
        console._width = _MIN_RENDER_WIDTH + 1
        console._height = console.size.height or 24
    return console


def _detected_width(stream: TextIO) -> int:
    """The stream's width, or the floor when it cannot be measured."""
    try:
        return shutil.get_terminal_size((_MIN_RENDER_WIDTH, 24)).columns
    except (OSError, ValueError):  # pragma: no cover - defensive
        return _MIN_RENDER_WIDTH


def table_box() -> Box:
    """Border set for our own tables, matching the terminal's Unicode ability."""
    return box.ROUNDED if _UNICODE_OK else box.ASCII


#: Below this many columns Rich squeezes the option-name column until `--url` renders
#: as `--u`, so `--help` stops naming the option. Measured: at 40 columns Typer's table
#: gives the name column four characters. A split pane or a phone SSH session is
#: exactly that narrow.
_HELP_MIN_WIDTH = 100

#: The floor for every console this module builds. Lower than the help floor because a
#: findings block reads fine at 80; the help table does not.
_MIN_RENDER_WIDTH = 80


def configure_typer_boxes(*, unicode_ok: bool) -> None:
    """Choose Typer's help-panel borders for the current terminal, and floor its width.

    Rich renders help panels with U+2500-family glyphs that a cp1252 console turns
    into mojibake, and neither ``Console(safe_box=...)`` nor a table-styles setting
    changes the *panel* border. Typer does not expose the Panel box, so the panel
    constructor is wrapped to inject the ASCII border when Unicode is unsafe
    (TERMINAL_UI_DESIGN.md section 10).

    The width floor wraps ``_get_rich_console`` rather than setting ``MAX_WIDTH``.
    ``MAX_WIDTH`` is read when the module is imported, which is too early to matter;
    the console object returned here is what Rich lays the help out in, so setting the
    width on it is honoured. A wrapped line is readable, a truncated option name is not.
    """
    global _UNICODE_OK
    from typer import rich_utils

    _UNICODE_OK = unicode_ok
    box_name = "ROUNDED" if unicode_ok else "ASCII"
    rich_utils.STYLE_OPTIONS_TABLE_BOX = box_name
    rich_utils.STYLE_COMMANDS_TABLE_BOX = box_name

    _install_help_width_floor(rich_utils)

    if unicode_ok:
        rich_utils.Panel = _RICH_PANEL
        return

    def ascii_panel(*args: Any, **kwargs: Any) -> Any:
        kwargs.setdefault("box", box.ASCII)
        return _RICH_PANEL(*args, **kwargs)

    rich_utils.Panel = ascii_panel


def _install_help_width_floor(rich_utils: Any) -> None:
    """Give Typer's help console a minimum width, so option names survive.

    Applied once: a second call would wrap the wrapper and the floor would be applied
    twice, which is harmless but makes the module's state harder to reason about.
    """
    if getattr(rich_utils, "_securion_width_floor", False):
        return

    original = rich_utils._get_rich_console

    def with_floor(stderr: bool = False) -> Any:
        console = original(stderr=stderr)
        # `Console.width` reads `size`, and `size` returns the stored `_width` only when
        # `_height` is set too. Assigning `width` alone therefore changes nothing: Rich
        # goes on to measure the real standard streams, which on a CI runner are pipes of
        # an unknown width. Setting both pins the geometry, which is the point — this is
        # what made `--help` lose its option names on Linux and not on Windows.
        # One column is deducted for a legacy Windows console, so the pinned value is
        # raised by one and the visible width still meets the floor.
        detected = console.size.width
        if detected < _HELP_MIN_WIDTH:
            console._width = _HELP_MIN_WIDTH + 1
            console._height = console.size.height or 24
        return console

    rich_utils._get_rich_console = with_floor
    rich_utils._securion_width_floor = True


def severity_style(severity: str) -> str:
    return SEVERITY_STYLES.get(severity.strip().lower(), SEVERITY_STYLES["unknown"])


def status_label(state: str) -> str:
    """Displayed word for a raw state. Unmapped states are shown verbatim.

    Showing an unknown state as-is is deliberate: guessing would risk presenting
    a failure as a success.
    """
    key = state.strip().lower()
    return _STATE_LABELS.get(key, key.upper().replace("_", "-"))


def status_style(state: str) -> str:
    return STATUS_STYLES.get(status_label(state), "dim")


def status_text(state: str) -> Text:
    """Status as text: the label always carries the meaning, colour is decoration."""
    label = status_label(state)
    return Text(label, style=STATUS_STYLES.get(label, "dim"))


_BANNER_ART = r"""
  ____              _ ____   ___  _   _
 / ___|  ___  ___  | |  _ \ / _ \| \ | |
 \___ \ / _ \/ __| | | |_) | | | |  \| |
  ___) |  __/ (__  | |  _ <| |_| | |\  |
 |____/ \___|\___| |_|_| \_\\___/|_| \_|
""".strip("\n")

#: Whether the active terminal can render Unicode box-drawing glyphs.
_UNICODE_OK = False

_BANNER_MIN_WIDTH = 60


def banner(version: str, *, width: int = 80) -> str:
    """Compact wordmark, or a one-line header on a narrow terminal.

    Always ASCII: the art must render identically on a cp1252 console.
    """
    if width < _BANNER_MIN_WIDTH:
        return f"SecuriON {version} - Security Assessment (Authorized testing only)"
    return (
        f"{_BANNER_ART}\n\n"
        f"       SecuriON Security Assessment\n"
        f"                 v{version}\n\n"
        f"       Authorized testing only"
    )


__all__ = [
    "ASCII_FALLBACK",
    "SEVERITY_STYLES",
    "STATUS_STYLES",
    "THEME",
    "banner",
    "configure_typer_boxes",
    "make_console",
    "severity_style",
    "status_label",
    "status_style",
    "status_text",
    "stream_encoding",
    "supports_color",
    "supports_unicode",
    "table_box",
]
