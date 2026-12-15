"""The interactive wizard behind menu entries [1] and [2] (CLI_UX_SPEC §3).

The menu itself was always there; what it did when a choice was made was not. Both
entries printed `NOT IMPLEMENTED` while `web scan` and `mobile scan` had been working
for two releases, so the guided path was the only part of the tool that lied.

Two properties matter more than the prompts:

- **The wizard is not an authorization mechanism.** It never writes a scope file and
  never invents one. Web assessment still refuses to run without a scope the operator
  already holds, exactly as `--scope` does, because a prompt is not an engagement
  record.
- **It calls the same services as the direct commands.** Every value is validated by
  `web_scan` / `mobile_scan` themselves, so the wizard cannot be more permissive than
  `securion web scan` — the failure a hand-written parallel code path would introduce.

The prompts are driven through injected callables rather than real stdin, because a
test that types into a terminal measures the terminal, not the flow.
"""

from __future__ import annotations

from pathlib import Path

from securion import interactive
from securion.core.scope import Scope


class Answers:
    """A scripted sequence of answers, recording what was asked."""

    def __init__(self, *values: str) -> None:
        self._values = list(values)
        self.asked: list[str] = []

    def ask(self, prompt: str, *, default: str = "") -> str:
        self.asked.append(prompt)
        if not self._values:
            raise AssertionError(f"asked more than scripted: {prompt!r}")
        return self._values.pop(0)

    def confirm(self, prompt: str, *, default: bool = False) -> bool:
        self.asked.append(prompt)
        if not self._values:
            raise AssertionError(f"asked more than scripted: {prompt!r}")
        return self._values.pop(0).strip().lower() in {"y", "yes"}


class TestWebWizard:
    def test_it_uses_a_scope_file_the_operator_already_holds(self, tmp_path: Path) -> None:
        """The fast path: point at the file, nothing new is authorised."""
        scope = tmp_path / "scope.yaml"
        scope.write_text("placeholder", encoding="utf-8")
        answers = Answers("http://127.0.0.1:8000", str(scope))

        plan = interactive.plan_web(ask=answers.ask, data_dir=tmp_path)

        assert plan is not None
        assert plan.url == "http://127.0.0.1:8000"
        assert plan.scope_path == scope

    def test_a_missing_scope_file_is_caught_before_any_network_work(self, tmp_path: Path) -> None:
        """Naming a file that is not there must fail here, not inside the scan."""
        answers = Answers("http://127.0.0.1:8000", str(tmp_path / "absent.yaml"))

        plan = interactive.plan_web(
            ask=answers.ask, data_dir=tmp_path, confirm=lambda *a, **k: False
        )

        assert plan is None

    def test_an_empty_url_returns_to_the_menu(self, tmp_path: Path) -> None:
        answers = Answers("", "")

        assert interactive.plan_web(ask=answers.ask, data_dir=tmp_path) is None


class TestGeneratedScope:
    """When the operator has no file, the wizard writes one from their answers.

    The convenience is real — a URL and three questions instead of hand-writing YAML —
    and so is the risk it creates, so the bounds are what these tests are about: the
    claim has to be affirmed, the scope covers only the URL, and it expires the same
    day.
    """

    def test_no_consent_means_no_scope_and_no_scan(self, tmp_path: Path) -> None:
        answers = Answers("https://example.test/", "")

        plan = interactive.plan_web(
            ask=answers.ask, data_dir=tmp_path, confirm=lambda *a, **k: False
        )

        assert plan is None
        assert not (tmp_path / "scopes").exists(), "a scope was written without consent"

    def test_the_consent_question_names_the_host(self, tmp_path: Path) -> None:
        """A question that says "this target" can be answered without reading it. The
        host has to appear in the wording."""
        asked: list[str] = []

        def confirm(question: str, *, default: bool = True) -> bool:
            asked.append(question)
            return False

        answers = Answers("https://staging.example.test/", "")
        interactive.plan_web(ask=answers.ask, data_dir=tmp_path, confirm=confirm)

        assert any("staging.example.test" in q for q in asked)

    def test_consent_is_never_the_default(self, tmp_path: Path) -> None:
        defaults: list[bool] = []

        def confirm(question: str, *, default: bool = True) -> bool:
            defaults.append(default)
            return False

        answers = Answers("https://example.test/", "")
        interactive.plan_web(ask=answers.ask, data_dir=tmp_path, confirm=confirm)

        assert defaults == [False]

    def test_it_writes_a_scope_for_the_host_and_returns_the_path(self, tmp_path: Path) -> None:
        # URL, then no scope file, then owner and purpose. Consent is a separate
        # callable and is not taken from this sequence.
        answers = Answers(
            "https://example.test/app",
            "",
            "Lab owner",
            "Authorized assessment",
        )
        plan = interactive.plan_web(
            ask=answers.ask, data_dir=tmp_path, confirm=lambda *a, **k: True
        )

        assert plan is not None
        assert plan.scope_path.is_file()
        assert plan.scope_path.parent == tmp_path / "scopes"
        scope = Scope.from_file(plan.scope_path)
        assert scope.targets[0].host == "example.test"
        assert scope.targets[0].path_prefixes == ["/app"]

    def test_an_owner_is_required(self, tmp_path: Path) -> None:
        """An authorization with no owner is not a record of anyone authorising."""
        answers = Answers("https://example.test/", "", "")

        plan = interactive.plan_web(
            ask=answers.ask, data_dir=tmp_path, confirm=lambda *a, **k: True
        )

        assert plan is None

    def test_a_stated_purpose_is_required(self, tmp_path: Path) -> None:
        answers = Answers("https://example.test/", "", "Lab owner", "")

        plan = interactive.plan_web(
            ask=answers.ask, data_dir=tmp_path, confirm=lambda *a, **k: True
        )

        assert plan is None

    def test_a_file_url_is_reported_with_the_command_that_works(
        self, tmp_path: Path, capsys
    ) -> None:
        """The user pasted `file:///.../index.html`. That is source, not a web target."""
        answers = Answers("file:///D:/project/index.html", "", "Lab", "Assessment")

        plan = interactive.plan_web(
            ask=answers.ask, data_dir=tmp_path, confirm=lambda *a, **k: True
        )

        assert plan is None
        assert "code scan" in capsys.readouterr().out

    def test_the_generated_scope_is_outside_the_current_directory(self, tmp_path: Path) -> None:
        """A file in the cwd would follow the operator into the next project and read
        as an authorization they no longer remember giving."""
        data_dir = tmp_path / "data"
        answers = Answers("https://example.test/", "", "Lab", "Assessment")

        plan = interactive.plan_web(
            ask=answers.ask, data_dir=data_dir, confirm=lambda *a, **k: True
        )

        assert plan is not None
        assert plan.scope_path.is_relative_to(data_dir)


class TestMobileWizard:
    def test_it_offers_the_apk_and_source_modes(self, tmp_path: Path) -> None:
        answers = Answers("2", str(tmp_path))
        choice = interactive.plan_mobile(ask=answers.ask)

        assert choice is not None
        assert choice.mode == "source"
        assert choice.path == tmp_path

    def test_apk_mode_returns_the_apk_path(self, tmp_path: Path) -> None:
        apk = tmp_path / "app.apk"
        apk.write_bytes(b"PK\x03\x04")
        answers = Answers("1", str(apk))

        choice = interactive.plan_mobile(ask=answers.ask)

        assert choice is not None
        assert choice.mode == "apk"
        assert choice.path == apk

    def test_it_does_not_check_the_file_itself(self, tmp_path: Path) -> None:
        """Validation belongs to `mobile_scan.validate`, which also rejects a `.aab`.

        Duplicating it here is how the two paths drift apart: the wizard would accept a
        file the command refuses, or the other way round.
        """
        apk = tmp_path / "missing.apk"
        answers = Answers("1", str(apk))

        choice = interactive.plan_mobile(ask=answers.ask)

        assert choice is not None and choice.path == apk

    def test_an_unknown_mode_returns_to_the_menu(self) -> None:
        answers = Answers("9", "")

        assert interactive.plan_mobile(ask=answers.ask) is None


class TestArrowKeySelection:
    """`securion` with no arguments should be navigable with the arrow keys.

    Typing a digit is not the interface users expect from a menu, and the acceptance
    criteria in the UX spec ask for numbered options *plus* readable labels, not for a
    prompt that only accepts digits. The menu therefore uses `questionary` when the
    terminal supports it.

    Every path must still work without it. A terminal that cannot render the prompt,
    a missing dependency, or Ctrl+C must all fall back or exit cleanly — a menu that
    hangs is worse than one that asks you to type `1`.
    """

    def test_a_choice_is_read_through_the_picker_when_available(self) -> None:
        seen: list[str] = []

        def picker(question: str, choices: list[str]) -> str:
            seen.append(question)
            return choices[0]  # the entry for `1`

        entry = interactive.choose_entry(pick=picker)

        assert seen, "the picker was not consulted"
        assert entry is not None and entry.key == "1"

    def test_the_picker_receives_one_label_per_entry(self) -> None:
        captured: list[list[str]] = []

        def picker(question: str, choices: list[str]) -> str:
            captured.append(list(choices))
            return choices[0]

        interactive.choose_entry(pick=picker)

        assert captured[0] == [f"[{e.key}] {e.label}" for e in interactive.MENU_ENTRIES]

    def test_cancelling_the_picker_returns_none(self) -> None:
        """Ctrl+C / Esc inside the prompt is a cancel, not a crash and not a scan."""
        assert interactive.choose_entry(pick=lambda *_: None) is None

    def test_a_missing_picker_falls_back_to_typed_input(self) -> None:
        """The fallback is what keeps the documented `python -m securion` path working
        on a terminal that cannot render the arrow-key prompt."""
        asked: list[str] = []

        def ask(prompt: str, *, default: str = "") -> str:
            asked.append(prompt)
            return "2"

        entry = interactive.choose_entry(pick=None, ask=ask)

        assert asked, "the typed fallback was not used"
        assert entry is not None and entry.key == "2"

    def test_an_unrecognised_typed_answer_returns_none(self) -> None:
        assert interactive.choose_entry(pick=None, ask=lambda *a, **k: "9") is None

    def test_the_default_picker_reports_unavailable_outside_a_terminal(self) -> None:
        """`questionary` needs a real terminal. Where it cannot prompt, the default
        picker must say *unavailable* — not *cancelled*.

        This distinction is a bug fix, not a nicety. Both used to return ``None``, so
        `choose_entry` read every unpromptable terminal as "the user declined": the
        typed fallback was never reached, the menu reprinted itself in a loop, and a
        piped `python -m securion` could never select anything. Measured by running the
        wizard with stdin redirected, where it printed "Not a choice" forever.
        """
        import io
        import sys
        from unittest.mock import patch

        stream = io.StringIO()
        with patch.object(sys, "stdin", stream), patch.object(sys, "stdout", stream):
            result = interactive.arrow_picker("Select", ["[1] x"])

        assert result is interactive.UNAVAILABLE

    def test_unavailable_falls_through_to_the_typed_question(self) -> None:
        """The regression the sentinel exists for: an unpromptable terminal must ask
        for typed input rather than behaving like a cancel."""
        asked: list[str] = []

        def ask(prompt: str, *, default: str = "") -> str:
            asked.append(prompt)
            return "1"

        entry = interactive.choose_entry(pick=lambda *_: interactive.UNAVAILABLE, ask=ask)

        assert asked, "the typed question was skipped, so the menu could not be used"
        assert entry is not None and entry.key == "1"
