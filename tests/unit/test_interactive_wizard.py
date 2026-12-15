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
    def test_it_asks_for_a_scope_file_and_refuses_without_one(self, tmp_path: Path) -> None:
        """The one thing the wizard must not smooth over.

        A guided flow that produced its own scope would turn "I clicked through some
        prompts" into an authorization record. It asks for the file already on disk and
        stops when there is none.
        """
        answers = Answers("http://127.0.0.1:8000", "")
        plan = interactive.plan_web(ask=answers.ask, data_dir=tmp_path)

        assert plan is None
        assert any("scope" in prompt.lower() for prompt in answers.asked)

    def test_it_returns_the_same_options_the_command_takes(self, tmp_path: Path) -> None:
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

        plan = interactive.plan_web(ask=answers.ask, data_dir=tmp_path)

        assert plan is None

    def test_an_empty_url_returns_to_the_menu(self, tmp_path: Path) -> None:
        answers = Answers("", "")

        assert interactive.plan_web(ask=answers.ask, data_dir=tmp_path) is None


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
