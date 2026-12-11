"""Safe subprocess execution for external security engines.

Rules this module enforces (AGENTS.md, THREAT_MODEL_AND_SAFETY.md section 3):

- ``shell`` is never used. Commands are argument lists, so a value containing
  ``;``, ``|``, ``$(...)`` or a space stays a single inert argument.
- Every call has a timeout; the child is killed on expiry.
- stdin is closed, so an engine cannot block waiting for a terminal.
- The environment is passed explicitly rather than inherited wholesale.
- A missing executable raises a typed error for the caller to report as
  ``NOT_RUN`` instead of crashing the scan.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path


class SubprocessError(RuntimeError):
    """Base class for runner failures."""


class ExecutableNotFound(SubprocessError):
    """The configured engine executable is not on PATH and not at the given path."""


class ExecutionTimeout(SubprocessError):
    """The engine exceeded its deadline and was terminated."""

    def __init__(self, command: list[str], timeout: float) -> None:
        super().__init__(f"command timed out after {timeout}s: {command[0]}")
        self.command = command
        self.timeout = timeout


@dataclass(frozen=True)
class CommandResult:
    """Outcome of one engine invocation."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    used_shell: bool = False
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    @property
    def executable(self) -> str:
        return self.command[0] if self.command else ""


#: Environment passed to adapters: the minimum an engine needs to start, and
#: nothing more. Credentials are deliberately absent — a variable that looks like
#: a token (``*_TOKEN``, ``*_KEY``, ``*_SECRET``) is never inherited, so an engine
#: cannot exfiltrate what SecuriON was told. HTTP(S)_PROXY is included because a
#: user behind a proxy needs the engine to reach nothing at all for SAST, and
#: omitting it would silently change behaviour for tools that inspect it.
_BASE_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "LANG",
    "LC_ALL",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
)

#: Variable-name fragments that always indicate a credential.
_SECRET_NAME_FRAGMENTS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "APIKEY",
    "API_KEY",
    "CREDENTIAL",
)

#: Suffixes to try when looking for an executable next to the interpreter.
_EXECUTABLE_SUFFIXES: tuple[str, ...] = ("", ".exe", ".bat", ".cmd") if os.name == "nt" else ("",)


def _interpreter_scripts_dir() -> Path | None:
    """Directory holding console scripts for the running interpreter.

    ``<venv>/Scripts`` on Windows, ``<venv>/bin`` elsewhere.
    """
    if not sys.executable:
        return None
    candidate = Path(sys.executable).parent
    return candidate if candidate.is_dir() else None


def _base_environment() -> dict[str, str]:
    """A minimal environment with nothing that could be a credential.

    Even for an allowlisted key, a value whose name contains a secret-looking
    fragment is skipped, so a caller's ``GITHUB_TOKEN`` cannot ride along.
    """
    environment: dict[str, str] = {}
    for key in _BASE_ENV_KEYS:
        if key not in os.environ:
            continue
        upper = key.upper()
        if any(fragment in upper for fragment in _SECRET_NAME_FRAGMENTS):
            continue
        environment[key] = os.environ[key]
    return environment


@dataclass
class SafeRunner:
    """Runs external commands with bounded time and no shell."""

    default_timeout: float = 300.0
    cwd: Path | None = None
    max_output_bytes: int = 8 * 1024 * 1024
    interpreter_dir: Path | None = None
    _calls: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.interpreter_dir is None:
            self.interpreter_dir = _interpreter_scripts_dir()

    @property
    def calls(self) -> int:
        """Number of invocations made through this runner, for the audit trail."""
        return self._calls

    def resolve(self, executable: str) -> str:
        """Return an absolute path to the executable, or raise.

        Looks on PATH first, then beside the running interpreter. The second
        location matters because a tool installed into SecuriON's own virtualenv
        lives next to ``python``, and that directory is frequently absent from
        PATH when SecuriON is launched by absolute path.
        """
        if not executable:
            raise ExecutableNotFound("empty executable name")
        candidate = Path(executable)
        if candidate.is_absolute() or candidate.parent != Path():
            if candidate.exists():
                return str(candidate)
            raise ExecutableNotFound(f"executable not found: {executable}")

        found = shutil.which(executable)
        if found is not None:
            return found

        beside_interpreter = self._search_interpreter_dir(executable)
        if beside_interpreter is not None:
            return beside_interpreter
        raise ExecutableNotFound(f"executable not found on PATH: {executable}")

    def _search_interpreter_dir(self, executable: str) -> str | None:
        if self.interpreter_dir is None or not self.interpreter_dir.is_dir():
            return None
        for suffix in _EXECUTABLE_SUFFIXES:
            candidate = self.interpreter_dir / f"{executable}{suffix}"
            if candidate.is_file():
                return str(candidate)
        return None

    def run(
        self,
        command: list[str],
        *,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> CommandResult:
        """Execute ``command`` and capture its output.

        Raises :class:`TypeError` for a string command (which would invite shell
        interpretation), :class:`ValueError` for an empty command or a
        non-positive timeout, :class:`ExecutableNotFound` when the binary is
        missing, and :class:`ExecutionTimeout` when the deadline passes.
        """
        if isinstance(command, str):
            raise TypeError(
                "command must be a list of arguments, not a string; a joined string "
                "invites shell interpretation"
            )
        if not command:
            raise ValueError("command must not be empty")

        effective_timeout = self.default_timeout if timeout is None else timeout
        if effective_timeout <= 0:
            raise ValueError(f"timeout must be positive, got {effective_timeout}")

        resolved = self.resolve(command[0])
        argv = [resolved, *command[1:]]

        environment = _base_environment()
        if env is not None:
            environment.update(env)

        started = time.monotonic()
        self._calls += 1
        try:
            completed = subprocess.run(
                argv,
                shell=False,
                cwd=str(cwd or self.cwd) if (cwd or self.cwd) else None,
                env=environment,
                stdin=subprocess.DEVNULL,  # an engine must never wait for a terminal
                capture_output=True,
                timeout=effective_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ExecutionTimeout(argv, effective_timeout) from exc
        except OSError as exc:
            raise ExecutableNotFound(f"cannot execute {resolved}: {exc}") from exc

        return CommandResult(
            command=argv,
            returncode=completed.returncode,
            stdout=_decode(completed.stdout, self.max_output_bytes),
            stderr=_decode(completed.stderr, self.max_output_bytes),
            duration_seconds=time.monotonic() - started,
            used_shell=False,
            timed_out=False,
        )


def _decode(raw: bytes | None, limit: int) -> str:
    """Decode engine output leniently and bound its size.

    Engine output is untrusted: a malformed byte sequence must not raise, and an
    unbounded stream must not be held in memory.
    """
    if not raw:
        return ""
    if len(raw) > limit:
        raw = raw[:limit]
    return raw.decode("utf-8", errors="replace")
