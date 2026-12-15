"""Environment and dependency diagnostics (PRD FR-02).

Absent optional engines are reported as NOT AVAILABLE. They never crash the CLI
and never appear as a passing check.
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from securion import __version__
from securion.adapters.registry import build_default_registry
from securion.core.config import validate_config_file
from securion.core.subprocess import find_executable
from securion.storage.database import Database
from securion.terminal import table_box


@dataclass(frozen=True)
class AdapterStatus:
    """Availability of one engine. `implemented` distinguishes "wired up but the
    engine is missing" from "not built yet", which are very different reports."""

    adapter_id: str
    display_name: str
    phase: str
    executables: tuple[str, ...]
    available: bool
    detail: str
    implemented: bool = False
    requires_network: bool = False

    @property
    def status_text(self) -> str:
        """Availability phrased so the reader can tell "not built yet" from
        "built, but the engine is missing"."""
        if self.implemented:
            return "available" if self.available else "NOT AVAILABLE"
        # A dependency (a JDK, say) is reported as detected or missing, never as
        # an adapter status.
        return "NOT IMPLEMENTED" if not self.available else "detected (not integrated yet)"


@dataclass(frozen=True)
class DoctorReport:
    python_version: str
    executable: str
    platform: str
    package_version: str
    data_dir: Path
    config_ok: bool
    config_message: str
    database_ok: bool
    database_detail: str
    adapters: list[AdapterStatus] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "python": self.python_version,
            "executable": self.executable,
            "platform": self.platform,
            "package_version": self.package_version,
            "data_dir": str(self.data_dir),
            "config": {"ok": self.config_ok, "message": self.config_message},
            "database": {"ok": self.database_ok, "detail": self.database_detail},
            "adapters": [
                {
                    "adapter_id": a.adapter_id,
                    "name": a.display_name,
                    "phase": a.phase,
                    "implemented": a.implemented,
                    "available": a.available,
                    "requires_network": a.requires_network,
                    "detail": a.detail,
                }
                for a in self.adapters
            ],
            "notes": self.notes,
        }


def _which(candidates: tuple[str, ...]) -> str | None:
    """Locate any of ``candidates``. Synced with the runner's lookup deliberately:
    doctor must not report an engine MISSING that a scan would have found."""
    for name in candidates:
        found = find_executable(name)
        if found:
            return found
    return None


def _adapter_status(
    adapter_id: str, display_name: str, phase: str, executables: tuple[str, ...]
) -> AdapterStatus:
    found = _which(executables)
    if found is None:
        return AdapterStatus(
            adapter_id=adapter_id,
            display_name=display_name,
            phase=phase,
            executables=executables,
            available=False,
            detail=f"{' or '.join(executables)} not found on PATH",
        )
    return AdapterStatus(
        adapter_id=adapter_id,
        display_name=display_name,
        phase=phase,
        executables=executables,
        available=True,
        detail=found,
    )


#: Tools that are not adapters. Shipped adapters are enumerated from the registry
#: instead, so this list can never drift from reality — MobSF and ZAP were removed
#: from it as their adapters landed.
PLANNED_ADAPTERS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("adb", "Android Debug Bridge", "Phase 5", ("adb", "adb.exe")),
    ("jadx", "JADX", "Phase 4", ("jadx", "jadx.bat")),
    ("java", "Java runtime", "ZAP/MobSF", ("java", "java.exe")),
)


def _implemented_adapter_statuses() -> list[AdapterStatus]:
    """Availability of every adapter SecuriON actually ships, from the registry."""
    statuses: list[AdapterStatus] = []
    try:
        registry = build_default_registry()
        report = registry.availability_report()
    except Exception as exc:
        return [
            AdapterStatus(
                adapter_id="registry",
                display_name="adapter registry",
                phase="-",
                executables=(),
                available=False,
                detail=f"could not enumerate adapters: {type(exc).__name__}: {exc}",
                implemented=True,
            )
        ]

    for adapter_id in registry.ids():
        try:
            descriptor = registry.get(adapter_id).describe()
            display, executables = descriptor.display_name, descriptor.executable_names
            phase, requires_network = "implemented", descriptor.requires_network
        except Exception as exc:
            display, executables = adapter_id, ()
            phase, requires_network = "implemented", False
            statuses.append(
                AdapterStatus(
                    adapter_id=adapter_id,
                    display_name=display,
                    phase=phase,
                    executables=(),
                    available=False,
                    detail=f"could not describe adapter: {type(exc).__name__}: {exc}",
                    implemented=True,
                )
            )
            continue

        availability = report.get(adapter_id)
        if availability is None:
            available, detail = False, "no availability result"
        elif availability.is_available:
            version = availability.version or "unknown"
            detail = f"{availability.found_at} (version {version})"
            available = True
        else:
            available, detail = False, availability.reason

        statuses.append(
            AdapterStatus(
                adapter_id=adapter_id,
                display_name=display,
                phase=phase,
                executables=executables,
                available=available,
                detail=detail,
                implemented=True,
                requires_network=requires_network,
            )
        )
    return statuses


def collect(data_dir: Path, config_file: Path | None = None) -> DoctorReport:
    """Gather diagnostic facts. Never raises for a missing optional tool."""
    data_dir = data_dir.expanduser().resolve()

    if config_file is not None:
        config_ok, config_message = validate_config_file(config_file)
    else:
        config_ok, config_message = True, "no config file supplied; using defaults"

    database_ok = False
    database_detail = "not checked"
    try:
        db = Database(data_dir / "securion.db")
        try:
            db.migrate()
            health = db.health()
            database_ok = health.ok
            database_detail = f"{health.path} ({health.detail})"
        finally:
            db.close()
    except Exception as exc:
        database_detail = f"unavailable: {exc}"

    report = DoctorReport(
        python_version=platform.python_version(),
        executable=sys.executable,
        platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
        package_version=__version__,
        data_dir=data_dir,
        config_ok=config_ok,
        config_message=config_message,
        database_ok=database_ok,
        database_detail=database_detail,
        adapters=[
            *_implemented_adapter_statuses(),
            *(_adapter_status(*spec) for spec in PLANNED_ADAPTERS),
        ],
    )

    implemented = [a for a in report.adapters if a.implemented]
    planned = [a for a in report.adapters if not a.implemented]

    notes: list[str] = []
    absent = [a.adapter_id for a in implemented if not a.available]
    if absent:
        notes.append(
            "Implemented but not installed: "
            + ", ".join(absent)
            + ". SecuriON does not download or bundle third-party engines; install "
            "them from their official sources. Checks that need them report NOT RUN."
        )
    if planned:
        notes.append(
            "Not implemented yet: "
            + ", ".join(f"{a.adapter_id} ({a.phase})" for a in planned)
            + ". The related commands report NOT IMPLEMENTED and no scan is performed."
        )
    if any(a.requires_network and a.available for a in implemented):
        notes.append(
            "Some adapters reach a public advisory service. They require explicit "
            "consent per run and send dependency names and versions only."
        )
    return report


def render(console: Console, report: DoctorReport) -> None:
    """Human-readable diagnostics.

    Output stays ASCII: the legacy Windows console encodes to cp1252, where
    characters such as U+2014 render as mojibake. Status is text, never colour
    alone, so the output survives a monochrome piped terminal.
    """
    console.print(f"[bold]SecuriON[/bold] doctor - version {report.package_version}")
    console.print()

    env = Table(title="Environment", show_header=False, box=None)
    env.add_column("Field", style="bold")
    env.add_column("Value", overflow="fold")
    env.add_row("Python", report.python_version)
    env.add_row("Executable", report.executable)
    env.add_row("Platform", report.platform)
    env.add_row("Data directory", str(report.data_dir))
    console.print(env)
    console.print()

    state = Table(title="Storage and configuration", show_header=True, box=table_box())
    state.add_column("Component", no_wrap=True)
    state.add_column("Status", no_wrap=True)
    state.add_column("Detail", overflow="fold")
    state.add_row(
        "Configuration",
        "valid" if report.config_ok else "INVALID",
        report.config_message,
    )
    state.add_row(
        "Database",
        "ok" if report.database_ok else "NOT READY",
        report.database_detail,
    )
    console.print(state)
    console.print()

    # One block per adapter: an 80-column table shreds long paths into confetti.
    console.print("[bold]Engines[/bold]")
    for adapter in report.adapters:
        network = " (network: opt-in)" if adapter.requires_network else ""
        console.print(
            f"  {adapter.adapter_id:18}  {adapter.display_name:26}  {adapter.status_text}{network}"
        )
        console.print(f"  {'':18}  {adapter.detail}")

    for note in report.notes:
        console.print()
        console.print(f"[dim]{note}[/dim]")
