"""SQLite repository and migration tests (IMPLEMENTATION_PLAN Phase 1 acceptance)."""

from __future__ import annotations

from pathlib import Path

import pytest

from securion.models import (
    CodeLocation,
    Evidence,
    EvidenceKind,
    ExecutionStatus,
    Finding,
    Scan,
    ScanStatus,
    Severity,
    TargetType,
    ToolRun,
    ToolRunStatus,
    ValidationStatus,
)
from securion.storage.database import Database
from securion.storage.repository import ScanRepository


@pytest.fixture
def repo(tmp_path: Path) -> ScanRepository:
    db = Database(tmp_path / "securion.db")
    db.migrate()
    repository = ScanRepository(db)
    yield repository
    db.close()


def make_scan() -> Scan:
    return Scan(
        target_type=TargetType.CODEBASE,
        target_display="./repo",
        profile="static",
        scope_id=None,
    )


class TestMigrations:
    def test_migrate_is_idempotent(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "x.db")
        db.migrate()
        db.migrate()
        assert db.schema_version() >= 1
        db.close()

    def test_fresh_db_reports_version_zero_before_migrate(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "x.db")
        assert db.schema_version() == 0
        db.close()

    def test_creates_expected_tables(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "x.db")
        db.migrate()
        names = db.table_names()
        assert {"scans", "findings", "evidence", "tool_runs", "schema_version"} <= names
        db.close()


class TestScans:
    def test_save_and_load_roundtrip(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        loaded = repo.get_scan(scan.scan_id)
        assert loaded is not None
        assert loaded.scan_id == scan.scan_id
        assert loaded.target_type is TargetType.CODEBASE

    def test_persistence_survives_close_and_reopen(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "y.db")
        db.migrate()
        scan = repo_save(db)
        db.close()

        db2 = Database(tmp_path / "y.db")
        db2.migrate()
        assert ScanRepository(db2).get_scan(scan.scan_id) is not None
        db2.close()

    def test_unknown_scan_returns_none(self, repo: ScanRepository) -> None:
        assert repo.get_scan("00000000-0000-0000-0000-000000000000") is None

    def test_update_scan_status(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        scan.status = ScanStatus.COMPLETED
        repo.save_scan(scan)
        loaded = repo.get_scan(scan.scan_id)
        assert loaded is not None
        assert loaded.status is ScanStatus.COMPLETED

    def test_list_scans_is_newest_first(self, repo: ScanRepository) -> None:
        a, b = make_scan(), make_scan()
        repo.save_scan(a)
        repo.save_scan(b)
        ids = [s.scan_id for s in repo.list_scans()]
        assert ids.index(b.scan_id) < ids.index(a.scan_id)

    def test_list_scans_respects_limit(self, repo: ScanRepository) -> None:
        for _ in range(5):
            repo.save_scan(make_scan())
        assert len(repo.list_scans(limit=2)) == 2


class TestFindings:
    def _finding(self, scan: Scan, **overrides: object) -> Finding:
        base: dict[str, object] = {
            "scan_id": scan.scan_id,
            "title": "SQL Injection",
            "category": "injection",
            "sub_category": "sql",
            "asset_id": "asset-1",
            "location": "src/controllers/user.py",
            "severity": Severity.HIGH,
            "confidence": "high",
            "validation_status": ValidationStatus.CONFIRMED,
            "execution_status": ExecutionStatus.FINDING,
            "source_adapter": "semgrep",
            "source_rule_id": "python.sqlalchemy.raw",
            "code_location": CodeLocation(
                file_path="src/controllers/user.py", start_line=42, start_column=18
            ),
        }
        base.update(overrides)
        return Finding(**base)  # type: ignore[arg-type]

    def test_finding_roundtrip_preserves_code_location(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        repo.save_findings(scan.scan_id, [self._finding(scan)])

        loaded = repo.get_findings(scan.scan_id)
        assert len(loaded) == 1
        loc = loaded[0].code_location
        assert loc is not None
        assert loc.file_path == "src/controllers/user.py"
        assert loc.start_line == 42
        assert loc.start_column == 18

    def test_missing_line_survives_roundtrip_as_none(self, repo: ScanRepository) -> None:
        """Never invent a line number on the way to storage or back."""
        scan = make_scan()
        repo.save_scan(scan)
        f = self._finding(scan, code_location=CodeLocation(file_path="a.py"))
        repo.save_findings(scan.scan_id, [f])
        loaded = repo.get_findings(scan.scan_id)[0]
        assert loaded.code_location is not None
        assert loaded.code_location.start_line is None

    def test_findings_scoped_to_scan(self, repo: ScanRepository) -> None:
        a, b = make_scan(), make_scan()
        repo.save_scan(a)
        repo.save_scan(b)
        repo.save_findings(a.scan_id, [self._finding(a)])
        assert repo.get_findings(b.scan_id) == []

    def test_saving_same_finding_twice_does_not_duplicate(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        f = self._finding(scan)
        repo.save_findings(scan.scan_id, [f])
        repo.save_findings(scan.scan_id, [f])
        assert len(repo.get_findings(scan.scan_id)) == 1

    def test_distinct_fingerprints_both_stored(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        repo.save_findings(
            scan.scan_id,
            [self._finding(scan), self._finding(scan, source_rule_id="other.rule")],
        )
        assert len(repo.get_findings(scan.scan_id)) == 2


class TestEvidenceAndToolRuns:
    def test_sensitive_flag_roundtrips(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        ev = Evidence(
            scan_id=scan.scan_id,
            kind=EvidenceKind.TOOL_EXCERPT,
            summary="matched secret",
            sensitive=True,
            sha256="a" * 64,
        )
        repo.save_evidence([ev])
        loaded = repo.get_evidence(scan.scan_id)
        assert loaded[0].sensitive is True
        assert loaded[0].exportable is False

    def test_tool_run_roundtrip(self, repo: ScanRepository) -> None:
        scan = make_scan()
        repo.save_scan(scan)
        run = ToolRun(
            scan_id=scan.scan_id,
            adapter_id="zap",
            tool_name="OWASP ZAP",
            tool_version="2.15.0",
            status=ToolRunStatus.NOT_RUN,
            error_summary="engine not installed",
        )
        repo.save_tool_runs([run])
        loaded = repo.get_tool_runs(scan.scan_id)
        assert loaded[0].status is ToolRunStatus.NOT_RUN
        assert loaded[0].tool_version == "2.15.0"


class TestDatabaseHealth:
    def test_check_reports_ok_on_migrated_db(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "h.db")
        db.migrate()
        assert db.health().ok is True
        db.close()

    def test_check_reports_failure_on_unmigrated_db(self, tmp_path: Path) -> None:
        db = Database(tmp_path / "h.db")
        assert db.health().ok is False
        db.close()


def repo_save(db: Database) -> Scan:
    repository = ScanRepository(db)
    scan = make_scan()
    repository.save_scan(scan)
    return scan
