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

from securion import scope_writer
from securion.services.web_scan import WebScanOptions

#: An ``ask``-style prompt: (question, default=) -> the answer. Injected so a test
#: drives the flow without a terminal, and so the wizard does not depend on Typer.
Ask = Callable[..., str]

#: A yes/no question: (question, default=) -> bool. Separate from ``Ask`` because the
#: consent question must never be answered by accident with an empty line.
Confirm = Callable[..., bool]


@dataclass(frozen=True)
class MenuEntry:
    key: str
    label: str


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


#: A picker returns a label from ``choices``, ``None`` when the user cancelled (Esc,
#: Ctrl+C), or :data:`UNAVAILABLE` when it cannot prompt here at all. Those last two
#: are different outcomes: one is "the user said no", the other is "ask another way".
UNAVAILABLE = object()

Picker = Callable[[str, list[str]], "str | object | None"]


def arrow_picker(question: str, choices: list[str]) -> str | object | None:
    """Arrow-key selection, or :data:`UNAVAILABLE` when it cannot be done here.

    `questionary` needs a real terminal. In a pipe it fails, and a console that cannot
    render the prompt fails the same way; both mean "ask plainly instead", which is not
    the same as the user declining. Returning a sentinel rather than ``None`` keeps
    those apart: conflating them made the menu treat every unpromptable terminal as a
    cancel, so the typed fallback was never reached and the menu reprinted itself.
    """
    try:
        import questionary
    except ImportError:  # pragma: no cover - present on every normal install
        return UNAVAILABLE
    try:
        return questionary.select(question, choices=choices).ask()
    except Exception:
        # A prompt that cannot render is not a reason to fail the session.
        return UNAVAILABLE


def choose_entry(
    *,
    pick: Picker | None = None,
    ask: Ask | None = None,
) -> MenuEntry | None:
    """Ask which assessment to run. ``None`` means the user cancelled.

    The arrow-key picker is preferred because a menu that only accepts a typed digit
    is the one part of this program that feels older than it. Everything below the
    picker exists so its absence is never fatal: no terminal, no dependency, a failed
    prompt, or Ctrl+C all end up either at a typed question or out of the menu.
    """
    labels = [f"[{entry.key}] {entry.label}" for entry in MENU_ENTRIES]

    if pick is not None:
        answer = pick("Select an assessment", labels)
        if answer is None:
            return None
        if answer is not UNAVAILABLE:
            for entry, label in zip(MENU_ENTRIES, labels, strict=True):
                if answer == label:
                    return entry
            return entry_for(str(answer))
        # Fall through to the typed question rather than guessing.

    ask = ask or _typed_prompt
    return entry_for(ask("Select", default="0"))


def _typed_prompt(prompt: str, *, default: str = "") -> str:
    """The fallback question: a plain line of input, no escape sequences."""
    import typer

    return typer.prompt(prompt, default=default, show_default=False)


def plan_web(
    *,
    ask: Ask,
    data_dir: Path,
    default_scope: Path | None = None,
    confirm: Confirm | None = None,
) -> WebScanOptions | None:
    """Collect a web assessment plan, or ``None`` when the user backed out.

    Two ways to arrive at a scope, and the difference between them is the whole safety
    story:

    - **Point at a file you already hold.** Nothing new is authorised; the engagement
      record exists and SecuriON only reads it.
    - **Answer for a scope SecuriON writes.** The operator has to say, in a question
      whose wording names the claim, that they own the target or are authorised to test
      it — and the file is then sized to that one host for a few hours. Saying no ends
      the flow; so does an empty answer.

    Returns options, not a validated scan: `web_scan.execute` still runs every check,
    including the scope parse. Doing that here as well would be a second implementation
    of the boundary that matters most.
    """
    url = ask("Target URL: ").strip()
    if not url:
        return None

    scope_path = _existing_scope(ask=ask, default_scope=default_scope)
    if scope_path is None:
        scope_path = _generated_scope(url=url, ask=ask, confirm=confirm, data_dir=data_dir)
    if scope_path is None:
        return None

    return WebScanOptions(url=url, scope_path=scope_path)


def _existing_scope(*, ask: Ask, default_scope: Path | None) -> Path | None:
    """An operator-supplied file, or ``None`` if they did not name a usable one."""
    prompt = "Scope file (or Enter to write one from your answers): "
    if default_scope is not None:
        prompt = f"Scope file [{default_scope}]: "
    answer = ask(prompt, default=str(default_scope or "")).strip()
    if not answer:
        return None

    path = Path(answer).expanduser().resolve()
    if not path.is_file():
        # Checked before the scan so a typo does not look like a failed assessment.
        print(f"No scope file at {path}.")
        return None
    return path


def _generated_scope(*, url: str, ask: Ask, confirm: Confirm | None, data_dir: Path) -> Path | None:
    """Write a scope from the operator's answers, or explain why not.

    The consent question is asked separately from the target, and it is not
    default-yes. A prompt that defaulted to yes would make the recorded claim a
    formality, and the file is the only evidence that anyone was asked.
    """
    print()
    print("No scope file given. SecuriON can write one that covers exactly this URL.")
    print("It records your answers as the authorization, so they have to be true:")
    confirmed = (
        confirm(
            "I own " + target_host(url) + " or have permission to test it",
            default=False,
        )
        if confirm is not None
        else ask("Type 'yes' to confirm you own or may test this target: ").strip().lower()
        in {"y", "yes"}
    )
    if not confirmed:
        print("Not confirmed, so no scope was written and no request was sent.")
        return None

    owner = ask("Who authorizes this assessment (your name or organization): ").strip()
    if not owner:
        print("An authorization needs an owner; none was given.")
        return None

    purpose = ask("Purpose of the assessment: ").strip()
    if not purpose:
        print("An authorization needs a stated purpose; none was given.")
        return None

    try:
        document = scope_writer.build(url=url, owner=owner, purpose=purpose)
    except scope_writer.ScopeNotCreated as exc:
        print(str(exc))
        return None

    path = scope_writer.write(document, directory=_scope_dir(data_dir))
    print()
    print(f"Wrote {path}")
    print("It covers this one host, for a few hours, at one request per second.")
    print("Edit or delete it if that is not what you meant.")
    return path


def _scope_dir(data_dir: Path) -> Path:
    """Scopes written from the menu live with the other scan data, not in the cwd.

    A file dropped into the current directory would follow the operator into the next
    project and read as an authorization they no longer remember giving.
    """
    return data_dir / "scopes"


def target_host(url: str) -> str:
    """The host in ``url``, for a consent question that names what it covers."""
    from urllib.parse import urlsplit

    return urlsplit(url.strip()).hostname or url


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
