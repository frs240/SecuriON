"""SQLite storage with versioned migrations (ARCHITECTURE.md section 4)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

#: Each entry is applied in order; the index + 1 is the resulting schema version.
MIGRATIONS: tuple[tuple[str, str], ...] = (
    (
        "0001_initial",
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id        TEXT PRIMARY KEY,
            created_at     TEXT NOT NULL,
            target_type    TEXT NOT NULL,
            target_display TEXT NOT NULL,
            profile        TEXT NOT NULL,
            status         TEXT NOT NULL,
            payload        TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS findings (
            finding_id        TEXT PRIMARY KEY,
            scan_id           TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
            fingerprint       TEXT NOT NULL,
            severity          TEXT NOT NULL,
            validation_status TEXT NOT NULL,
            execution_status  TEXT NOT NULL,
            source_adapter    TEXT NOT NULL,
            file_path         TEXT,
            start_line        INTEGER,
            payload           TEXT NOT NULL,
            UNIQUE (scan_id, fingerprint)
        );

        CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(scan_id, severity);

        CREATE TABLE IF NOT EXISTS evidence (
            evidence_id  TEXT PRIMARY KEY,
            scan_id      TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
            finding_id   TEXT,
            kind         TEXT NOT NULL,
            sensitive    INTEGER NOT NULL DEFAULT 0,
            sha256       TEXT,
            payload      TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id);

        CREATE TABLE IF NOT EXISTS tool_runs (
            tool_run_id TEXT PRIMARY KEY,
            scan_id     TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
            adapter_id  TEXT NOT NULL,
            status      TEXT NOT NULL,
            payload     TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tool_runs_scan ON tool_runs(scan_id);
        """,
    ),
)


@dataclass(frozen=True)
class HealthReport:
    """Database readiness, with honest reasons when it is not usable."""

    ok: bool
    schema_version: int
    path: Path
    problems: list[str] = field(default_factory=list)

    @property
    def detail(self) -> str:
        if self.ok:
            return f"schema v{self.schema_version}"
        return "; ".join(self.problems) or "unknown problem"


class Database:
    """Owns the SQLite connection and schema version."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if self.path.parent and str(self.path.parent) not in ("", "."):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    # -- schema ------------------------------------------------------------

    def migrate(self) -> int:
        """Apply pending migrations. Safe to call repeatedly."""
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version ("
            "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        current = self.schema_version()
        for index, (_name, statements) in enumerate(MIGRATIONS, start=1):
            if index <= current:
                continue
            with self._conn:
                self._conn.executescript(statements)
                self._conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                    (index, datetime.now(UTC).isoformat()),
                )
        return self.schema_version()

    def schema_version(self) -> int:
        try:
            row = self._conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
        except sqlite3.OperationalError:
            return 0
        return int(row["v"]) if row and row["v"] is not None else 0

    def table_names(self) -> set[str]:
        rows = self._conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        return {row["name"] for row in rows}

    def health(self) -> HealthReport:
        problems: list[str] = []
        try:
            version = self.schema_version()
        except sqlite3.DatabaseError as exc:
            return HealthReport(False, 0, self.path, [f"database error: {exc}"])

        if version == 0:
            problems.append("schema not migrated (run migrations)")
        expected = {"scans", "findings", "evidence", "tool_runs", "schema_version"}
        missing = expected - self.table_names()
        if missing:
            problems.append(f"missing tables: {', '.join(sorted(missing))}")
        return HealthReport(not problems, version, self.path, problems)


def dumps(payload: dict[str, Any]) -> str:
    """Deterministic JSON for stable storage and reproducible exports."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def loads(text: str) -> dict[str, Any]:
    return json.loads(text)
