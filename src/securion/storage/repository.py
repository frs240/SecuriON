"""Repositories over the SQLite schema (CLI_AND_DATA_CONTRACTS.md section 4)."""

from __future__ import annotations

from typing import Any

from securion.models import Evidence, Finding, Scan, ToolRun
from securion.storage.database import Database, dumps, loads


class ScanRepository:
    """Persist and read back scans, findings, evidence and tool runs."""

    def __init__(self, db: Database) -> None:
        self._db = db

    # -- scans -------------------------------------------------------------

    def save_scan(self, scan: Scan) -> None:
        with self._db.connection:
            self._db.connection.execute(
                """
                INSERT INTO scans (scan_id, created_at, target_type, target_display,
                                   profile, status, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    target_type = excluded.target_type,
                    target_display = excluded.target_display,
                    profile = excluded.profile,
                    status = excluded.status,
                    payload = excluded.payload
                """,
                (
                    scan.scan_id,
                    scan.created_at.isoformat(),
                    scan.target_type.value,
                    scan.target_display,
                    scan.profile,
                    scan.status.value,
                    dumps(scan.model_dump(mode="json")),
                ),
            )

    def get_scan(self, scan_id: str) -> Scan | None:
        row = self._db.connection.execute(
            "SELECT payload FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        return Scan(**loads(row["payload"])) if row else None

    def list_scans(self, limit: int = 50) -> list[Scan]:
        rows = self._db.connection.execute(
            "SELECT payload FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
        ).fetchall()
        return [Scan(**loads(row["payload"])) for row in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with self._db.connection:
            cursor = self._db.connection.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        return cursor.rowcount > 0

    # -- findings ----------------------------------------------------------

    def save_findings(self, scan_id: str, findings: list[Finding]) -> None:
        """Upsert by ``(scan_id, fingerprint)`` so re-runs do not duplicate.

        A repeat sighting keeps the original ``finding_id`` and ``first_seen`` and
        refreshes ``last_seen``, so a finding has one identity across scans.
        """
        with self._db.connection:
            for finding in findings:
                existing = self._db.connection.execute(
                    "SELECT payload FROM findings WHERE scan_id = ? AND fingerprint = ?",
                    (scan_id, finding.fingerprint),
                ).fetchone()

                payload = finding.model_dump(mode="json")
                finding_id = finding.finding_id
                if existing:
                    previous = loads(existing["payload"])
                    finding_id = previous.get("finding_id", finding_id)
                    payload["first_seen"] = previous.get("first_seen", payload["first_seen"])
                payload["finding_id"] = finding_id
                payload["scan_id"] = scan_id

                loc = finding.code_location
                self._db.connection.execute(
                    """
                    INSERT INTO findings (finding_id, scan_id, fingerprint, severity,
                                          validation_status, execution_status, source_adapter,
                                          file_path, start_line, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scan_id, fingerprint) DO UPDATE SET
                        severity = excluded.severity,
                        validation_status = excluded.validation_status,
                        execution_status = excluded.execution_status,
                        file_path = excluded.file_path,
                        start_line = excluded.start_line,
                        payload = excluded.payload
                    """,
                    (
                        finding_id,
                        scan_id,
                        finding.fingerprint,
                        finding.severity.value,
                        finding.validation_status.value,
                        finding.execution_status.value,
                        finding.source_adapter,
                        loc.file_path if loc else None,
                        loc.start_line if loc else None,
                        dumps(payload),
                    ),
                )

    def get_findings(self, scan_id: str) -> list[Finding]:
        rows = self._db.connection.execute(
            "SELECT payload FROM findings WHERE scan_id = ? ORDER BY rowid", (scan_id,)
        ).fetchall()
        return [Finding(**loads(row["payload"])) for row in rows]

    # -- evidence ----------------------------------------------------------

    def save_evidence(self, records: list[Evidence]) -> None:
        with self._db.connection:
            for item in records:
                self._db.connection.execute(
                    """
                    INSERT INTO evidence (evidence_id, scan_id, finding_id, kind,
                                          sensitive, sha256, payload)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(evidence_id) DO UPDATE SET payload = excluded.payload
                    """,
                    (
                        item.evidence_id,
                        item.scan_id,
                        item.finding_id,
                        item.kind.value,
                        int(item.sensitive),
                        item.sha256,
                        dumps(item.model_dump(mode="json")),
                    ),
                )

    def get_evidence(self, scan_id: str) -> list[Evidence]:
        rows = self._db.connection.execute(
            "SELECT payload FROM evidence WHERE scan_id = ? ORDER BY rowid", (scan_id,)
        ).fetchall()
        return [Evidence(**loads(row["payload"])) for row in rows]

    # -- tool runs ---------------------------------------------------------

    def save_tool_runs(self, runs: list[ToolRun]) -> None:
        with self._db.connection:
            for run in runs:
                self._db.connection.execute(
                    """
                    INSERT INTO tool_runs (tool_run_id, scan_id, adapter_id, status, payload)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(tool_run_id) DO UPDATE SET payload = excluded.payload
                    """,
                    (
                        run.tool_run_id,
                        run.scan_id,
                        run.adapter_id,
                        run.status.value,
                        dumps(run.model_dump(mode="json")),
                    ),
                )

    def get_tool_runs(self, scan_id: str) -> list[ToolRun]:
        rows = self._db.connection.execute(
            "SELECT payload FROM tool_runs WHERE scan_id = ? ORDER BY rowid", (scan_id,)
        ).fetchall()
        return [ToolRun(**loads(row["payload"])) for row in rows]

    def counts(self, scan_id: str) -> dict[str, Any]:
        """Row counts per table — used by ``doctor`` for database health."""
        return {
            table: self._db.connection.execute(
                f"SELECT COUNT(*) AS c FROM {table} WHERE scan_id = ?", (scan_id,)
            ).fetchone()["c"]
            for table in ("findings", "evidence", "tool_runs")
        }
