"""Engine catalogue and detection (V2.1 §3-§4, §8).

Read-only. This module answers one question: "what is on this machine, and is it
usable?" It never downloads, installs or changes the host. Installation will be a
separate, consent-gated step that calls this first.

Two rules from V2.1 decide the behaviour:

- **Detect before install.** A compatible existing installation is reused, never
  re-obtained.
- **The setup registry is advisory** (§6). A recorded path is checked first but not
  trusted: it may be gone, because the user moved or removed the tool. The fallback
  goes to PATH and the detail says the record was stale.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from securion.core.subprocess import find_executable


class EngineStatus(StrEnum):
    """V2.1 §8 status vocabulary."""

    AVAILABLE = "available"
    MISSING = "missing"
    INCOMPATIBLE = "incompatible"
    NEEDS_CONFIGURATION = "needs_configuration"
    ERROR = "error"
    NOT_REQUIRED = "not_required"


class InstallMethod(StrEnum):
    PIP = "pip"
    OFFICIAL_BINARY = "official_binary"
    DAEMON = "daemon"
    DOCKER = "docker"
    PLATFORM_TOOLS = "platform_tools"


@dataclass(frozen=True)
class EngineDefinition:
    """What an engine is and how to find it.

    ``version_arguments`` is a tuple, never a shell string: the probe builds an argv
    list, so a definition cannot become a command-injection surface.
    """

    engine_id: str
    display_name: str
    executable_names: tuple[str, ...]
    install_method: InstallMethod
    official_source: str
    minimum_version: str | None = None
    version_arguments: tuple[str, ...] = ("--version",)
    #: A service is reached by endpoint; there is no binary to locate.
    is_service: bool = False
    #: False for a transport utility such as ADB, which is not a vulnerability scanner.
    is_scanner: bool = True
    notes: str = ""

    @property
    def is_executable(self) -> bool:
        return bool(self.executable_names)


#: A version number inside a version string: `semgrep 1.189.0` and `v1.189.0` both
#: contain `1.189.0`. Numeric parts are compared as integers, so 1.9.9 < 1.10.0.
_VERSION_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")


def parse_version(text: str | None) -> tuple[int, ...] | None:
    """Extract a comparable version tuple, or ``None`` when there is no number.

    ``None`` is the honest answer for a string like "built from source": refusing an
    engine because its version could not be read would be guessing that it is too old.
    """
    if not text:
        return None
    match = _VERSION_RE.search(text)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)


#: The six engines V2.1 names, in the order that document lists them.
ENGINES: tuple[EngineDefinition, ...] = (
    EngineDefinition(
        engine_id="zap",
        display_name="OWASP ZAP",
        executable_names=("zap", "zap.sh", "zap.bat"),
        install_method=InstallMethod.DAEMON,
        official_source="https://www.zaproxy.org/download/",
        is_service=True,
        notes=(
            "Runs as a separate daemon and needs Java 17+. SecuriON connects to a "
            "running instance; it does not start one for you."
        ),
    ),
    EngineDefinition(
        engine_id="mobsf",
        display_name="MobSF",
        executable_names=("mobsf",),
        install_method=InstallMethod.DOCKER,
        official_source="https://github.com/MobSF/Mobile-Security-Framework-MobSF",
        is_service=True,
        notes=(
            "A server, usually in Docker. Docker itself is a prerequisite SecuriON "
            "detects but never installs or enables."
        ),
    ),
    EngineDefinition(
        engine_id="semgrep",
        display_name="Semgrep",
        executable_names=("semgrep", "semgrep.exe"),
        install_method=InstallMethod.PIP,
        official_source="https://semgrep.dev/docs/getting-started/",
        notes="SecuriON's SAST engine, run with its own vendored rule packs.",
    ),
    EngineDefinition(
        engine_id="gitleaks",
        display_name="Gitleaks",
        executable_names=("gitleaks", "gitleaks.exe"),
        install_method=InstallMethod.OFFICIAL_BINARY,
        official_source="https://github.com/gitleaks/gitleaks/releases",
        notes=(
            "Not used: SecuriON's secret scanner is built in (ADR-016). Listed so the "
            "engine manager reports it rather than pretending it does not exist."
        ),
    ),
    EngineDefinition(
        engine_id="osv-scanner",
        display_name="OSV-Scanner",
        executable_names=("osv-scanner", "osv-scanner.exe"),
        install_method=InstallMethod.OFFICIAL_BINARY,
        official_source="https://github.com/google/osv-scanner/releases",
        notes=(
            "Not used: dependency analysis runs through pip-audit (ADR-017), which "
            "covers Python only. Listed for the same reason as Gitleaks."
        ),
    ),
    EngineDefinition(
        engine_id="adb",
        display_name="Android Debug Bridge",
        executable_names=("adb", "adb.exe"),
        install_method=InstallMethod.PLATFORM_TOOLS,
        official_source="https://developer.android.com/tools/releases/platform-tools",
        is_scanner=False,
        notes="A device bridge, not a vulnerability scanner. Runtime testing is deferred.",
    ),
)

ENGINES_BY_ID: dict[str, EngineDefinition] = {e.engine_id: e for e in ENGINES}


@dataclass(frozen=True)
class Detection:
    """What was found for one engine on this machine."""

    engine_id: str
    status: EngineStatus
    path: str | None = None
    version: str | None = None
    detail: str = ""

    @property
    def is_usable(self) -> bool:
        return self.status is EngineStatus.AVAILABLE

    def to_dict(self) -> dict[str, str | bool | None]:
        return {
            "engine_id": self.engine_id,
            "status": self.status.value,
            "path": self.path,
            "version": self.version,
            "detail": self.detail,
            "usable": self.is_usable,
        }


#: A probe takes a resolved executable path and returns its version, or None when the
#: version cannot be read. Injected in tests so nothing is launched for real.
VersionProbe = Callable[[str], str | None]


def _definition_for(executable: str) -> EngineDefinition | None:
    name = Path(executable).name.lower()
    for definition in ENGINES:
        if any(name.startswith(candidate.lower()) for candidate in definition.executable_names):
            return definition
    return None


def _default_probe(executable: str) -> str | None:
    """Ask the tool for its version with an argv list and a timeout."""
    definition = _definition_for(executable)
    arguments = definition.version_arguments if definition else ("--version",)
    try:
        completed = subprocess.run(
            [executable, *arguments],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (completed.stdout or "").strip() or (completed.stderr or "").strip()
    return text.splitlines()[0] if text else None


def detect(
    engine: EngineDefinition,
    *,
    which: Callable[[str], str | None] | None = None,
    probe: VersionProbe | None = None,
    registered_path: str | None = None,
) -> Detection:
    """Locate an engine and read its version. Changes nothing on the host.

    ``which`` is resolved at call time rather than bound as a default, so a test can
    substitute it: a suite that only passes because a real engine happens to be
    installed is testing this machine, not this code.
    """
    which = which or find_executable
    probe = probe or _default_probe

    if not engine.is_executable:
        return Detection(
            engine_id=engine.engine_id,
            status=EngineStatus.NEEDS_CONFIGURATION,
            detail="this engine is reached through a service, not an executable",
        )

    found: str | None = None
    stale_note = ""
    if registered_path:
        if Path(registered_path).is_file():
            found = registered_path
        else:
            stale_note = f"recorded path no longer exists ({registered_path}); "

    if found is None:
        for name in engine.executable_names:
            located = which(name)
            if located:
                found = located
                break

    if found is None:
        searched = " or ".join(engine.executable_names)
        return Detection(
            engine_id=engine.engine_id,
            status=EngineStatus.MISSING,
            detail=f"{stale_note}{searched} not found on PATH",
        )

    version = probe(found)
    if version is None:
        return Detection(
            engine_id=engine.engine_id,
            status=EngineStatus.ERROR,
            path=found,
            detail=f"found at {found} but its version could not be read",
        )

    if engine.minimum_version and not _meets_minimum(version, engine.minimum_version):
        return Detection(
            engine_id=engine.engine_id,
            status=EngineStatus.INCOMPATIBLE,
            path=found,
            version=version,
            detail=(
                f"{stale_note}found {version}, but this release supports "
                f"{engine.minimum_version} or newer"
            ),
        )

    return Detection(
        engine_id=engine.engine_id,
        status=EngineStatus.AVAILABLE,
        path=found,
        version=version,
        detail=f"{stale_note}found at {found}",
    )


def _meets_minimum(version_text: str, minimum: str) -> bool:
    """True unless a real comparison shows the found version is older.

    An unreadable version on either side returns True: the engine is reported present
    with its raw version string, because inventing an incompatibility from a string
    nobody could parse would block a working tool.
    """
    found = parse_version(version_text)
    required = parse_version(minimum)
    if found is None or required is None:
        return True
    return found >= required


def detect_all(**kwargs: object) -> list[Detection]:
    """Detect every known engine, in the order V2.1 lists them."""
    return [detect(engine, **kwargs) for engine in ENGINES]  # type: ignore[arg-type]


__all__ = [
    "ENGINES",
    "ENGINES_BY_ID",
    "Detection",
    "EngineDefinition",
    "EngineStatus",
    "InstallMethod",
    "detect",
    "detect_all",
]
