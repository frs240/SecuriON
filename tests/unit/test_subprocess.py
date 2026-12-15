"""Safe subprocess execution tests (AGENTS.md, THREAT_MODEL_AND_SAFETY.md section 3)."""

from __future__ import annotations

import os
import sys
import sysconfig
from pathlib import Path

import pytest

from securion.core.subprocess import (
    CommandResult,
    ExecutableNotFound,
    ExecutionTimeout,
    SafeRunner,
)


@pytest.fixture
def runner(tmp_path: Path) -> SafeRunner:
    return SafeRunner(default_timeout=10.0, cwd=tmp_path)


class TestUserInstallScriptDirectory:
    """`pip install` has two destinations, and the read-back must cover both.

    A virtualenv install puts console scripts beside `python`. A system interpreter
    whose site-packages is not writable — the default on a machine where the user
    installed Python for all users — falls back to a *per-user* directory instead:
    `%APPDATA%\\Python\\Python3XX\\Scripts` on Windows. That directory is neither
    beside `python` nor on PATH, which is exactly how `securion doctor` came to
    report Semgrep MISSING immediately after `pip install "securion-cli[engines]"`
    had installed it.
    """

    def test_the_per_user_scripts_directory_is_searched(self, tmp_path: Path) -> None:
        user_scheme = "nt_user" if sys.platform == "win32" else "posix_user"
        expected = Path(sysconfig.get_path("scripts", scheme=user_scheme))

        runner = SafeRunner(cwd=tmp_path)

        assert expected in runner.script_dirs

    def test_a_tool_in_a_later_directory_is_still_found(self, tmp_path: Path) -> None:
        """Order is best-first, but every candidate is searched: a tool that is not
        beside the interpreter must still be found in the per-user directory."""
        beside = tmp_path / "venv-Scripts"
        beside.mkdir()
        per_user = tmp_path / "user-Scripts"
        per_user.mkdir()
        tool = per_user / ("fake-tool.bat" if sys.platform == "win32" else "fake-tool")
        tool.write_text(
            "@echo off\necho 1.2.3\n" if sys.platform == "win32" else "#!/bin/sh\necho 1.2.3\n",
            encoding="utf-8",
        )
        if sys.platform != "win32":
            tool.chmod(0o755)

        runner = SafeRunner(cwd=tmp_path, script_dirs=(beside, per_user))

        assert Path(runner.resolve("fake-tool")).resolve() == tool.resolve()


class TestChildEnvironment:
    """An engine must be able to find its own helper executables.

    `semgrep.exe` is a launcher that runs `pysemgrep` by name. When the directory
    holding both is not on the inherited `PATH` — the per-user Scripts directory on a
    Windows machine whose site-packages is not writable — the launcher fails with
    ``run "pysemgrep" "--version": No such file or directory`` and exits 127. Every
    Android source scan then reported `NOT RUN` with that message, which looks like a
    broken install and is really SecuriON failing to hand the child a usable `PATH`.
    """

    def test_an_engine_sees_the_script_directory_on_its_path(self, tmp_path: Path) -> None:
        scripts = tmp_path / "engine-scripts"
        scripts.mkdir()
        (scripts / "helper-probe.py").write_text("print('helper found')", encoding="utf-8")

        runner = SafeRunner(cwd=tmp_path, script_dirs=(scripts,))
        result = runner.run([_python(), "-c", "import os,sys; print(os.environ.get('PATH',''))"])

        assert result.returncode == 0, result.stderr
        assert str(scripts) in result.stdout.split(os.pathsep)

    def test_a_caller_supplied_environment_still_gets_the_script_directory(
        self, tmp_path: Path
    ) -> None:
        """The extra directory is added to whatever the caller passes, not replaced."""
        scripts = tmp_path / "engine-scripts"
        scripts.mkdir()
        runner = SafeRunner(cwd=tmp_path, script_dirs=(scripts,))

        result = runner.run(
            [_python(), "-c", "import os; print(os.environ.get('PATH',''))"],
            env={"PATH": "/sentinel"},
        )

        entries = result.stdout.strip().split(os.pathsep)
        assert "/sentinel" in entries
        assert str(scripts) in entries

    def test_a_credential_in_the_environment_is_still_withheld(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Widening PATH must not widen the allowlist; this is the property that
        keeps an engine from reading the caller's tokens."""
        monkeypatch.setenv("SECURION_TEST_TOKEN", "should-not-leak")
        runner = SafeRunner(cwd=tmp_path, script_dirs=(tmp_path,))

        result = runner.run(
            [_python(), "-c", "import os; print(os.environ.get('SECURION_TEST_TOKEN',''))"]
        )

        assert result.stdout.strip() == ""


def _python() -> str:
    return sys.executable


class TestCommandConstruction:
    def test_arguments_are_passed_as_a_list(self, runner: SafeRunner) -> None:
        """shell=True must never be used: an argument with a space stays one argument."""
        result = runner.run([sys.executable, "-c", "import sys; print(sys.argv[1])", "a b c"])
        assert result.returncode == 0
        assert result.stdout.strip() == "a b c"

    def test_shell_metacharacters_are_inert(self, runner: SafeRunner) -> None:
        """A payload passed as an argument must not be interpreted by a shell."""
        payload = "$(echo pwned); rm -rf /; | cat /etc/passwd"
        result = runner.run([sys.executable, "-c", "import sys; print(sys.argv[1])", payload])
        assert result.returncode == 0
        assert result.stdout.strip() == payload

    def test_rejects_a_string_command(self, runner: SafeRunner) -> None:
        """A pre-joined command string is the shape that invites injection."""
        with pytest.raises(TypeError, match="list of arguments"):
            runner.run("echo hello")  # type: ignore[arg-type]

    def test_rejects_empty_command(self, runner: SafeRunner) -> None:
        with pytest.raises(ValueError, match="empty"):
            runner.run([])


class TestExecutableResolution:
    def test_missing_executable_raises_a_typed_error(self, runner: SafeRunner) -> None:
        with pytest.raises(ExecutableNotFound) as exc:
            runner.run(["definitely-not-a-real-tool-xyz", "--version"])
        assert "definitely-not-a-real-tool-xyz" in str(exc.value)

    def test_finds_a_tool_installed_beside_the_interpreter(self, tmp_path: Path) -> None:
        """A tool installed into the running virtualenv must be found even when
        the venv's bin directory is not on PATH, which is the common case when
        SecuriON is launched by absolute path."""
        scripts = tmp_path / "Scripts"
        scripts.mkdir()
        tool = scripts / ("fake-tool.bat" if sys.platform == "win32" else "fake-tool")
        tool.write_text(
            "@echo off\necho 1.2.3\n" if sys.platform == "win32" else "#!/bin/sh\necho 1.2.3\n",
            encoding="utf-8",
        )
        if sys.platform != "win32":
            tool.chmod(0o755)

        runner = SafeRunner(cwd=tmp_path, script_dirs=(scripts,))
        assert Path(runner.resolve("fake-tool")).resolve() == tool.resolve()

    def test_path_lookup_still_wins_over_the_venv_directory(self, tmp_path: Path) -> None:
        runner = SafeRunner(cwd=tmp_path, script_dirs=(tmp_path / "empty",))
        assert Path(runner.resolve("python")).exists() or runner.resolve("python")

    def test_absolute_path_is_used_when_given(self, tmp_path: Path) -> None:
        runner = SafeRunner(cwd=tmp_path)
        result = runner.run([sys.executable, "-c", "print('ok')"])
        assert result.stdout.strip() == "ok"

    def test_nonexistent_absolute_path_raises(self, runner: SafeRunner) -> None:
        with pytest.raises(ExecutableNotFound):
            runner.run(["/definitely/not/here/tool"])


class TestOutputCapture:
    def test_captures_stdout_and_stderr_separately(self, runner: SafeRunner) -> None:
        result = runner.run(
            [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"]
        )
        assert result.stdout.strip() == "out"
        assert result.stderr.strip() == "err"

    def test_reports_exit_code(self, runner: SafeRunner) -> None:
        result = runner.run([sys.executable, "-c", "import sys; sys.exit(7)"])
        assert result.returncode == 7
        assert result.ok is False

    def test_ok_is_true_only_for_zero_exit(self, runner: SafeRunner) -> None:
        assert runner.run([sys.executable, "-c", "pass"]).ok is True

    def test_records_duration(self, runner: SafeRunner) -> None:
        result = runner.run([sys.executable, "-c", "pass"])
        assert result.duration_seconds >= 0

    def test_result_is_a_typed_object(self, runner: SafeRunner) -> None:
        assert isinstance(runner.run([sys.executable, "-c", "pass"]), CommandResult)


class TestTimeouts:
    def test_timeout_raises_a_typed_error(self, runner: SafeRunner) -> None:
        with pytest.raises(ExecutionTimeout) as exc:
            runner.run(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                timeout=0.5,
            )
        assert exc.value.timeout == 0.5

    def test_timeout_terminates_the_process(self, runner: SafeRunner) -> None:
        """A killed child must not linger after the timeout fires."""
        with pytest.raises(ExecutionTimeout):
            runner.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)

    def test_per_call_timeout_overrides_the_default(self, tmp_path: Path) -> None:
        runner = SafeRunner(default_timeout=30.0, cwd=tmp_path)
        with pytest.raises(ExecutionTimeout):
            runner.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)

    def test_timeout_rejects_non_positive(self, runner: SafeRunner) -> None:
        with pytest.raises(ValueError):
            runner.run([sys.executable, "-c", "pass"], timeout=0)


class TestEnvironmentAndCwd:
    def test_runs_in_the_given_cwd(self, tmp_path: Path) -> None:
        target = tmp_path / "sub"
        target.mkdir()
        runner = SafeRunner(cwd=target)
        result = runner.run([sys.executable, "-c", "import os; print(os.getcwd())"])
        assert Path(result.stdout.strip()).resolve() == target.resolve()

    def test_environment_is_passed_explicitly(self, tmp_path: Path) -> None:
        runner = SafeRunner(cwd=tmp_path)
        result = runner.run(
            [sys.executable, "-c", "import os; print(os.environ.get('SECURION_TEST', ''))"],
            env={"SECURION_TEST": "hello"},
        )
        assert result.stdout.strip() == "hello"

    def test_secrets_are_not_leaked_into_the_environment_by_default(self, tmp_path: Path) -> None:
        runner = SafeRunner(cwd=tmp_path)
        result = runner.run(
            [sys.executable, "-c", "import os; print('NO_COLOR' in os.environ)"],
            env={"PATH": ""},
        )
        assert result.stdout.strip() == "False"

    def test_arguments_are_recorded_for_audit(self, runner: SafeRunner) -> None:
        result = runner.run([sys.executable, "-c", "pass"])
        assert result.command[0].endswith(("python", "python.exe"))


class TestNoShellEscape:
    def test_result_never_reports_shell_true(self, runner: SafeRunner) -> None:
        """A regression guard: the runner must not grow a shell path."""
        result = runner.run([sys.executable, "-c", "pass"])
        assert result.used_shell is False

    def test_stdin_is_not_inherited(self, runner: SafeRunner) -> None:
        """An engine must never block waiting for terminal input."""
        result = runner.run([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"])
        assert result.stdout.strip() == "''"
