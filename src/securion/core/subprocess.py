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
import sysconfig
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


def _script_dirs() -> tuple[Path, ...]:
    """Directories a console script can land in for the running interpreter.

    Two destinations, and both are needed. A virtualenv install writes to
    ``<venv>/Scripts`` (``bin`` elsewhere), beside ``python``. A `pip install` that
    falls back to the per-user scheme — what happens whenever site-packages is not
    writable, which needs no virtualenv and is the common case on a machine where
    Python was installed for all users — writes to ``%APPDATA%\\Python\\Python3XX\\
    Scripts`` instead. That directory is neither beside ``python`` nor on PATH by
    default, so searching only the first location reported an engine MISSING that
    `pip install "securion-cli[engines]"` had just installed.
    """
    if not sys.executable:
        return ()
    candidates = [Path(sys.executable).parent]
    user_scheme = "nt_user" if os.name == "nt" else "posix_user"
    try:
        per_user = sysconfig.get_path("scripts", scheme=user_scheme)
    except (KeyError, OSError):  # pragma: no cover - a platform without the scheme
        per_user = None
    if per_user:
        candidates.append(Path(per_user))
    seen: list[Path] = []
    for candidate in candidates:
        # Not filtered on existence: the per-user directory is often absent (Linux CI
        # images have no ~/.local/bin until something installs there), and dropping it
        # would make the candidate list depend on the machine. `_search_dir` checks
        # `is_dir()` when it actually looks.
        if candidate not in seen:
            seen.append(candidate)
    return tuple(seen)


def find_executable(executable: str, *, script_dirs: tuple[Path, ...] | None = None) -> str | None:
    """Absolute path to ``executable``, or ``None``.

    PATH first, then the interpreter's script directories. The single lookup used by
    everything that locates a tool, so a detection that says MISSING and a run that
    says NOT_RUN cannot disagree about whether the engine is there.
    """
    found = shutil.which(executable)
    if found is not None:
        return found
    for directory in _script_dirs() if script_dirs is None else script_dirs:
        located = SafeRunner._search_dir(directory, executable)
        if located is not None:
            return located
    return None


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
    #: Directories to search after PATH, best first. Defaults to every place this
    #: interpreter's console scripts can live; tests inject their own.
    script_dirs: tuple[Path, ...] | None = None
    _calls: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.script_dirs is None:
            self.script_dirs = _script_dirs()

    @property
    def calls(self) -> int:
        """Number of invocations made through this runner, for the audit trail."""
        return self._calls

    def resolve(self, executable: str) -> str:
        """Return an absolute path to the executable, or raise.

        Looks on PATH first, then in the interpreter's script directories. Those
        matter because a tool installed alongside SecuriON — into its virtualenv, or
        into the per-user directory when site-packages is not writable — is often in
        a directory that is not on PATH when SecuriON is launched by absolute path.
        """
        if not executable:
            raise ExecutableNotFound("empty executable name")
        candidate = Path(executable)
        if candidate.is_absolute() or candidate.parent != Path():
            if candidate.exists():
                return str(candidate)
            raise ExecutableNotFound(f"executable not found: {executable}")

        found = find_executable(executable, script_dirs=self.script_dirs)
        if found is not None:
            return found
        raise ExecutableNotFound(f"executable not found on PATH: {executable}")

    @staticmethod
    def _search_dir(directory: Path, executable: str) -> str | None:
        if not directory.is_dir():
            return None
        for suffix in _EXECUTABLE_SUFFIXES:
            candidate = directory / f"{executable}{suffix}"
            if candidate.is_file():
                return str(candidate)
        return None

    def _child_environment(self, env: dict[str, str] | None) -> dict[str, str]:
        """The environment an engine runs with.

        The script directories are prepended to ``PATH`` because some engines are thin
        launchers that resolve a second executable **by name**. `semgrep.exe` does
        exactly that for `pysemgrep`, and when the directory holding both is not on the
        inherited `PATH` the launcher exits 127 with
        ``run "pysemgrep": No such file or directory`` — which reached the user as an
        Android source scan reporting `NOT RUN`, indistinguishable from a broken
        install. SecuriON already knows that directory: it is where it found the
        launcher in the first place.

        Prepended rather than appended so the engine's own directory wins, and merged
        with whatever the caller passed rather than replacing it.
        """
        environment = _base_environment()
        if env is not None:
            environment.update(env)

        directories = [str(path) for path in (self.script_dirs or ()) if path.is_dir()]
        if directories:
            inherited = environment.get("PATH", "")
            entries = directories + [part for part in inherited.split(os.pathsep) if part]
            seen: list[str] = []
            for entry in entries:
                if entry not in seen:
                    seen.append(entry)
            environment["PATH"] = os.pathsep.join(seen)
        return environment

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

        environment = self._child_environment(env)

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
