"""Consent-gated installation (V2.1 §4, §9).

The narrowest useful installer: `pip install <engine>` for the engines SecuriON itself
runs. Everything the spec is emphatic about is enforced structurally:

- **Detection first.** An available engine is reused; the installer never runs.
- **Consent is explicit.** Without ``confirmed=True`` nothing executes, and the caller
  gets a plan it can show first.
- **Dry run executes nothing** and returns the same plan.
- **Argument arrays only.** The runner receives a list; there is no shell string.
- **Exit code zero is not success.** The caller's ``verify`` detection decides, because
  a package can install and still fail to produce a usable executable.

Deliberately absent: a downloader. Engines that ship as release binaries need checksum
verification against official metadata, and a half-built downloader is worse than none.
Those engines report their official source and stop.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass

from securion.engines import Detection, EngineDefinition, EngineStatus, InstallMethod

#: An argv runner: (argv, timeout) → (returncode, stdout, stderr). Injected so tests
#: never launch a real installer.
Runner = Callable[[list[str], float], tuple[int, str, str]]

_DEFAULT_TIMEOUT = 900.0

#: Engines this installer knows how to install, and the package name to ask pip for.
_PIP_PACKAGES: dict[str, str] = {
    "semgrep": "semgrep",
}


@dataclass(frozen=True)
class InstallPlan:
    """What an install would do, shown before consent."""

    engine_id: str
    argv: list[str]
    source: str
    scope: str

    def __post_init__(self) -> None:
        if not self.argv:
            raise ValueError("an install plan with an empty command is not a plan")

    def describe(self) -> str:
        return (
            f"Install {self.engine_id}\n"
            f"  command: {' '.join(self.argv)}\n"
            f"  source:  {self.source}\n"
            f"  scope:   {self.scope}\n"
            f"  note:    this changes the active Python environment; it is not removed "
            f"by SecuriON"
        )


@dataclass(frozen=True)
class InstallOutcome:
    engine_id: str
    status: EngineStatus
    detail: str
    command: list[str] | None = None
    plan: InstallPlan | None = None
    cancelled: bool = False
    dry_run: bool = False
    reused: bool = False

    @property
    def succeeded(self) -> bool:
        return self.status is EngineStatus.AVAILABLE


def build_pip_plan(engine: EngineDefinition, *, python_executable: str) -> InstallPlan:
    """A pip install into the running environment, as an argv list."""
    if engine.install_method is not InstallMethod.PIP:
        raise ValueError(
            f"{engine.engine_id} does not install through pip (method: "
            f"{engine.install_method.value}). Engines distributed as release binaries "
            f"are reported with their official source instead."
        )
    package = _PIP_PACKAGES.get(engine.engine_id)
    if package is None:
        raise ValueError(f"no pip package is registered for {engine.engine_id!r}")

    return InstallPlan(
        engine_id=engine.engine_id,
        argv=[python_executable, "-m", "pip", "install", "--upgrade", package],
        source=engine.official_source,
        scope="current-environment",
    )


def install(
    engine: EngineDefinition,
    *,
    detection: Detection,
    python_executable: str | None = None,
    confirmed: bool,
    dry_run: bool = False,
    runner: Runner | None = None,
    verify: Callable[[], Detection] | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> InstallOutcome:
    """Install one engine, or explain why not.

    Order is the contract: reuse → plan → consent → dry run → execute → verify. Each
    step can only be reached if the previous one permitted it.
    """
    if detection.status is EngineStatus.AVAILABLE:
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.AVAILABLE,
            detail=f"already available at {detection.path}",
            reused=True,
        )

    if engine.install_method is not InstallMethod.PIP:
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.MISSING,
            detail=(
                f"{engine.engine_id} is distributed as a release binary or a service. "
                f"Install it from {engine.official_source}; SecuriON does not download it."
            ),
        )

    plan = build_pip_plan(engine, python_executable=python_executable or sys.executable)

    # Order matters: a dry run reports the plan whether or not consent was given, because
    # showing what would happen is how a user decides whether to consent.
    if dry_run:
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=detection.status,
            detail="dry run: nothing was installed",
            plan=plan,
            dry_run=True,
        )

    if not confirmed:
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=detection.status,
            detail="not installed: consent was not given",
            plan=plan,
            cancelled=True,
        )

    runner = runner or _default_runner
    try:
        returncode, _stdout, stderr = runner(plan.argv, timeout)
    except TimeoutError:
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.ERROR,
            detail="the installer timed out; re-run it yourself to see the output",
            command=plan.argv,
            plan=plan,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.ERROR,
            detail=f"could not start the installer: {exc}",
            command=plan.argv,
            plan=plan,
        )

    if returncode != 0:
        reason = (stderr or "").strip().splitlines()
        return InstallOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.ERROR,
            detail=reason[-1] if reason else f"the installer exited {returncode}",
            command=plan.argv,
            plan=plan,
        )

    if verify is not None:
        after = verify()
        if after.status is not EngineStatus.AVAILABLE:
            return InstallOutcome(
                engine_id=engine.engine_id,
                status=after.status,
                detail=(
                    "the installer succeeded but the engine could not be verified "
                    f"({after.detail}); check your PATH"
                ),
                command=plan.argv,
                plan=plan,
            )

    return InstallOutcome(
        engine_id=engine.engine_id,
        status=EngineStatus.AVAILABLE,
        detail="installed and verified",
        command=plan.argv,
        plan=plan,
    )


def _default_runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
    completed = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return completed.returncode, completed.stdout or "", completed.stderr or ""


__all__ = ["InstallOutcome", "InstallPlan", "build_pip_plan", "install"]
