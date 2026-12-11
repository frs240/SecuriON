"""Interactive home menu.

The menu is deliberately limited to two assessment choices plus exit: API and
source-code capabilities live inside those workflows, not beside them
(CLI_UX_SPEC.md section 10, ADR-005).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MenuEntry:
    key: str
    label: str
    phase: str | None = None


MENU_ENTRIES: tuple[MenuEntry, ...] = (
    MenuEntry("1", "Web Application Pentest", "Phase 3"),
    MenuEntry("2", "Mobile Application Pentest", "Phase 4"),
    MenuEntry("0", "Exit"),
)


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
