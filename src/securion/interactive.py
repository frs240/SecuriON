"""Interactive home menu and the wizard behind it.

The menu is deliberately limited to two assessment choices plus exit: API and
source-code capabilities live inside those workflows, not beside them
(CLI_UX_SPEC.md section 10, ADR-005).

The wizard's job is narrow on purpose. It collects the arguments a user would have
typed and hands them to the same services the direct commands call; it validates
nothing itself that a service already validates. Two consequences follow:

- A guided flow cannot be more permissive than `securion web scan`. Anything it let
  through, the command would have let through too.
- It never creates an authorization. Web assessment asks for a scope file that already
  exists, and stops if there is none — clicking through prompts is not an engagement
  record.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from securion.services.web_scan import WebScanOptions

#: An ``ask``-style prompt: (question, default=) -> the answer. Injected so a test
#: drives the flow without a terminal, and so the wizard does not depend on Typer.
Ask = Callable[..., str]


@dataclass(frozen=True)
class MenuEntry:
    key: str
    label: str
    phase: str | None = None


MENU_ENTRIES: tuple[MenuEntry, ...] = (
    MenuEntry("1", "Web Application Pentest"),
    MenuEntry("2", "Mobile Application Pentest"),
    MenuEntry("0", "Exit"),
)


@dataclass(frozen=True)
class MobileChoice:
    """What the mobile wizard collected. ``mode`` is ``apk`` or ``source``."""

    mode: str
    path: Path


def render_menu() -> str:
    """Plain-text rendering, usable without a colour-capable terminal."""
    width = max(len(entry.label) for entry in MENU_ENTRIES)
    lines = ["SecuriON - select an assessment:", ""]
    lines.extend(f"[{entry.key}] {entry.label.ljust(width)}" for entry in MENU_ENTRIES)
    return "\n".join(lines)


def entry_for(key: str) -> MenuEntry | None:
    for entry in MENU_ENTRIES:
        if entry.key == key.strip():
            return entry
    return None


def plan_web(
    *, ask: Ask, data_dir: Path, default_scope: Path | None = None
) -> WebScanOptions | None:
    """Collect a web assessment plan, or ``None`` when the user backed out.

    Returns options, not a validated scan: `web_scan.execute` still runs every check,
    including the scope parse. Doing that here as well would be a second implementation
    of the boundary that matters most.
    """
    _ = data_dir
    url = ask("Target URL: ").strip()
    if not url:
        return None

    prompt = "Scope file: " if default_scope is None else f"Scope file [{default_scope}]: "
    answer = ask(prompt, default=str(default_scope or "")).strip()
    if not answer:
        print(
            "A scope file is required and cannot be generated here: it is the record of "
            "who authorized this assessment. Copy config/authorized-scope.example.yaml, "
            "fill in the real engagement, and run again."
        )
        return None

    scope_path = Path(answer).expanduser().resolve()
    if not scope_path.is_file():
        # Checked before the scan so a typo does not look like a failed assessment.
        print(f"No scope file at {scope_path}.")
        return None

    return WebScanOptions(url=url, scope_path=scope_path)


def plan_mobile(*, ask: Ask, default_path: Path | None = None) -> MobileChoice | None:
    """Collect an Android target, or ``None`` when the user backed out.

    The file is not validated here: `mobile_scan.validate` knows that a `.aab` must be
    converted first and that only ``static`` applies. Repeating those rules would let
    the two paths disagree.
    """
    print("   [1] APK file")
    print("   [2] Android project directory")
    mode_answer = ask("Target type [1]: ", default="1").strip() or "1"
    if mode_answer == "0":
        return None
    if mode_answer not in {"1", "2"}:
        print(f"Unrecognised option: {mode_answer!r}. Enter 1 or 2.")
        return None

    label = "APK path: " if mode_answer == "1" else "Project directory: "
    prompt = label if default_path is None else f"{label[:-2]} [{default_path}]: "
    answer = ask(prompt, default=str(default_path or "")).strip()
    if not answer:
        return None

    return MobileChoice(
        mode="apk" if mode_answer == "1" else "source",
        path=Path(answer).expanduser().resolve(),
    )
