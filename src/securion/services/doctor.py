"""Environment and dependency diagnostics (PRD FR-02).

Absent optional engines are reported as NOT AVAILABLE. They never crash the CLI
and never appear as a passing check.
"""

from __future__ import annotations

import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from securion import __version__
from securion.core.config import validate_config_file
from securion.storage.database import Database
from securion.terminal import table_box


@dataclass(frozen=True)
class AdapterStatus:
    """Availability of one optional external engine."""

    adapter_id: str
    display_name: str
    phase: str
    executables: tuple[str, ...]
    available: bool
    detail: str

    @property
    def status_text(self) -> str:
        return "available" if self.available else "NOT AVAILABLE"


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
                    "implemented": False,
                    "available": a.available,
                    "detail": a.detail,
                }
                for a in self.adapters
            ],
            "notes": self.notes,
        }


def _which(candidates: tuple[str, ...]) -> str | None:
    for name in candidates:
        found = shutil.which(name)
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


#: Engines SecuriON plans to integrate. None are wired up in Phase 1.
PLANNED_ADAPTERS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("zap", "OWASP ZAP", "Phase 3", ("zap.sh", "zap.bat", "zap.exe")),
    ("mobsf", "MobSF", "Phase 4", ("mobsf", "mobsf.exe")),
    ("semgrep", "Semgrep (SAST)", "Phase 2", ("semgrep", "semgrep.exe")),
    ("gitleaks", "Gitleaks (secrets)", "Phase 2", ("gitleaks", "gitleaks.exe")),
    ("osv-scanner", "OSV-Scanner (SCA)", "Phase 2", ("osv-scanner", "osv-scanner.exe")),
    ("adb", "Android Debug Bridge", "Phase 5", ("adb", "adb.exe")),
    ("jadx", "JADX", "Phase 4", ("jadx", "jadx.bat")),
    ("java", "Java runtime", "Phase 3/4", ("java", "java.exe")),
)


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
        adapters=[_adapter_status(*spec) for spec in PLANNED_ADAPTERS],
    )

    notes = [
        "No scanner adapters are implemented in Phase 1: every assessment "
        "command reports NOT_IMPLEMENTED and no scan is performed.",
    ]
    if not any(a.available for a in report.adapters):
        notes.append(
            "No optional external engine was detected on PATH. SecuriON does not "
            "download or bundle third-party executables; install them from their "
            "official sources when the corresponding phase is available."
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
    console.print("[bold]Optional engines (no adapter implemented yet)[/bold]")
    for adapter in report.adapters:
        console.print(
            f"  {adapter.adapter_id:12}  {adapter.display_name:24}  "
            f"{adapter.phase:8}  {adapter.status_text}"
        )
        console.print(f"  {'':12}  {adapter.detail}")

    for note in report.notes:
        console.print()
        console.print(f"[dim]{note}[/dim]")
