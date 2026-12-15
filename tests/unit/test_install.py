"""Consent-gated installation (V2.1 §4, §9).

Only the pip route is implemented, and only for an engine SecuriON itself uses. The
safety properties under test are the ones the spec is emphatic about:

- **Detection first.** A compatible installation is reused; nothing is downloaded.
- **No consent, no change.** Declining leaves the host byte-identical.
- **Dry run changes nothing.** `--dry-run` prints the plan and stops.
- **Argument arrays, never a shell.** The command is a list.
- **No silent elevation.** The pip route installs into the current environment; that is
  stated, not escalated.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from securion.engines import ENGINES_BY_ID, Detection, EngineStatus
from securion.engines.install import InstallPlan, build_pip_plan, install


class FakeRunner:
    """Records what would have run. Never launches anything."""

    def __init__(self, *, returncode: int = 0, stderr: str = "") -> None:
        self.calls: list[list[str]] = []
        self._returncode = returncode
        self._stderr = stderr

    def __call__(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(argv)
        return self._returncode, "", self._stderr


def missing() -> Detection:
    return Detection(engine_id="semgrep", status=EngineStatus.MISSING, detail="not found")


def available() -> Detection:
    return Detection(
        engine_id="semgrep", status=EngineStatus.AVAILABLE, path="/bin/semgrep", version="1.0"
    )


class TestPlanning:
    def test_a_plan_is_a_command_array_not_a_string(self) -> None:
        plan = build_pip_plan(ENGINES_BY_ID["semgrep"], python_executable="/env/bin/python")

        assert isinstance(plan.argv, list)
        assert all(isinstance(part, str) for part in plan.argv)

    def test_the_plan_uses_the_current_interpreter(self) -> None:
        """Installing with the interpreter that is running keeps the engine where the
        adapter will look for it."""
        plan = build_pip_plan(ENGINES_BY_ID["semgrep"], python_executable="/env/bin/python")

        assert plan.argv[:4] == ["/env/bin/python", "-m", "pip", "install"]
        assert "semgrep" in plan.argv[-1]

    def test_the_plan_shows_its_source(self) -> None:
        plan = build_pip_plan(ENGINES_BY_ID["semgrep"], python_executable="/x/python")

        assert plan.source == ENGINES_BY_ID["semgrep"].official_source
        assert plan.engine_id == "semgrep"

    def test_the_plan_records_the_scope(self) -> None:
        """pip installs into the active environment; the user must be told that rather
        than have it presented as a user-local, reversible change."""
        plan = build_pip_plan(ENGINES_BY_ID["semgrep"], python_executable="/x/python")

        assert plan.scope == "current-environment"

    def test_an_engine_without_a_pip_route_is_refused(self) -> None:
        with pytest.raises(ValueError, match="does not install through pip"):
            build_pip_plan(ENGINES_BY_ID["zap"], python_executable="/x/python")


class TestConsent:
    def test_declining_changes_nothing(self, tmp_path: Path) -> None:
        runner = FakeRunner()
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=False,
        )

        assert runner.calls == []
        assert outcome.status is EngineStatus.MISSING
        assert outcome.cancelled

    def test_dry_run_runs_nothing(self, tmp_path: Path) -> None:
        runner = FakeRunner()
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
            dry_run=True,
        )

        assert runner.calls == []
        assert outcome.dry_run
        assert outcome.plan is not None

    def test_an_available_engine_is_not_reinstalled(self) -> None:
        """V2.1 §4: reuse a compatible installation; do not download over it."""
        runner = FakeRunner()
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=available(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
        )

        assert runner.calls == []
        assert outcome.status is EngineStatus.AVAILABLE
        assert outcome.reused


class TestInstallation:
    def test_a_successful_install_reports_success_and_its_command(self) -> None:
        runner = FakeRunner(returncode=0)
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
        )

        assert runner.calls, "a confirmed install must actually run"
        assert outcome.status is EngineStatus.AVAILABLE
        assert outcome.command == runner.calls[0]

    def test_a_failed_install_is_not_reported_as_available(self) -> None:
        runner = FakeRunner(returncode=1, stderr="No matching distribution found")
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
        )

        assert outcome.status is EngineStatus.ERROR
        assert "matching distribution" in outcome.detail

    def test_success_is_verified_by_detecting_again_not_by_the_exit_code(self) -> None:
        """An exit code of 0 is not proof the engine now exists. The caller supplies a
        verifier; if it still finds nothing, the install is not a success."""
        runner = FakeRunner(returncode=0)
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
            verify=lambda: missing(),
        )

        assert outcome.status is not EngineStatus.AVAILABLE
        assert "could not be verified" in outcome.detail.lower()

    def test_verification_finds_the_engine_then_it_is_available(self) -> None:
        runner = FakeRunner(returncode=0)
        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
            verify=available,
        )

        assert outcome.status is EngineStatus.AVAILABLE

    def test_a_timeout_is_an_error_with_a_recovery_hint(self) -> None:
        def timing_out(argv: list[str], timeout: float) -> tuple[int, str, str]:
            raise TimeoutError("took too long")

        outcome = install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=timing_out,
            python_executable="/x/python",
            confirmed=True,
        )

        assert outcome.status is EngineStatus.ERROR
        assert "timed out" in outcome.detail.lower()

    def test_no_shell_is_used(self) -> None:
        """The runner signature takes an argv list; there is no string to inject into."""
        runner = FakeRunner()
        install(
            ENGINES_BY_ID["semgrep"],
            detection=missing(),
            runner=runner,
            python_executable="/x/python",
            confirmed=True,
        )

        assert isinstance(runner.calls[0], list)


class TestPlanText:
    def test_the_plan_can_be_shown_before_consent(self) -> None:
        plan = build_pip_plan(ENGINES_BY_ID["semgrep"], python_executable="/x/python")
        text = plan.describe()

        assert "semgrep" in text
        assert "https://" in text
        assert "current-environment" in text

    def test_an_empty_plan_is_not_possible(self) -> None:
        """A plan with no command would silently mean 'nothing to do'; construction
        rejects it instead."""
        with pytest.raises(ValueError, match="empty"):
            InstallPlan(engine_id="x", argv=[], source="https://x", scope="user")


class TestEnginesExtra:
    """`pip install "securion-cli[engines]"` promises the pip-installable engines in the
    same command as the CLI. That promise is declared in two places — the extra and
    `_PIP_PACKAGES` — and a user who installs the extra and then finds `securion setup`
    wants something the extra never installed would be reading a broken contract."""

    def extra(self) -> list[str]:
        import tomllib

        root = Path(__file__).resolve().parents[2]
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        return project["optional-dependencies"]["engines"]

    def test_the_extra_covers_every_engine_this_installer_can_install(self) -> None:
        from securion.engines.install import _PIP_PACKAGES

        names = {spec.split(">")[0].split("=")[0].strip().lower() for spec in self.extra()}

        assert names >= set(_PIP_PACKAGES.values()), (
            "an engine that `securion setup` can install is missing from the [engines] "
            "extra, so installing the extra would not be enough"
        )

    def test_the_extra_includes_the_dependency_scanner(self) -> None:
        """pip-audit has no catalogue entry (ADR-017 runs it through an adapter), so the
        extra is the only place it is declared. Losing it here silently removes the only
        easy way to get dependency analysis."""
        names = {spec.split(">")[0].split("=")[0].strip().lower() for spec in self.extra()}

        assert names == {"semgrep", "pip-audit"}
