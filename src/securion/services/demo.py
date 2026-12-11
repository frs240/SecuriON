"""Demo scan: an honest, empty scan record for exercising the reporting path.

It records that **no checks were executed**. It is not an assessment, it spawns
no subprocess, and it produces no findings. Phase 1 has no scanner, so this is
the only way to exercise persist → render end to end.
"""

from __future__ import annotations

import platform
import sys
from datetime import UTC, datetime
from pathlib import Path

from securion import __version__
from securion.models import Scan, ScanStatus, TargetType
from securion.services import reports

DEMO_LIMITATION = (
    "Demo scan: no security checks were executed and no findings were produced. "
    "This record exercises the reporting path only and says nothing about any target."
)


def create(data_dir: Path) -> reports.ScanResult:
    """Persist an empty demo scan and export HTML and JSON from it."""
    db = reports.open_database(data_dir)
    try:
        now = datetime.now(UTC)
        scan = Scan(
            target_type=TargetType.CODEBASE,
            target_display="./demo (no checks executed)",
            profile="static",
            status=ScanStatus.COMPLETED,
            started_at=now,
            finished_at=now,
            environment={
                "python": platform.python_version(),
                "os": f"{platform.system()} {platform.release()}",
                "executable": sys.executable,
            },
            tool_versions={"securion": __version__},
            limitations=[DEMO_LIMITATION],
        )
        reports.ScanRepository(db).save_scan(scan)
    finally:
        db.close()

    result = reports.load(data_dir, scan.scan_id)
    if result is None:  # pragma: no cover - defensive
        raise RuntimeError(f"failed to persist demo scan {scan.scan_id}")

    reports.write_metadata(result)
    reports.export(result, "html")
    reports.export(result, "json")
    return result
