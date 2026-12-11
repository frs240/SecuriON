"""Android APK assessment service (Phase 4).

Local and static: the APK is read, never executed, and never uploaded.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from securion.adapters.base import AdapterResult
from securion.adapters.registry import build_default_registry
from securion.android.apk import ApkArchiveError, open_apk, read_manifest
from securion.android.manifest import parse_manifest_bytes
from securion.core.orchestrator import OrchestrationResult, Orchestrator
from securion.models import Scan, ScanStatus, TargetType, ToolRun, ToolRunStatus
from securion.services import reports
from securion.services.code_scan import relocate_raw_artifacts
from securion.storage.repository import ScanRepository

#: `--checks` groups for this target.
CHECK_GROUPS: dict[str, str] = {
    "manifest": "securion-android-manifest",
    "secrets": "securion-android-manifest",
}


class MobileScanError(ValueError):
    """Input problem that prevents a scan. Reported as exit 2."""


@dataclass(frozen=True)
class MobileScanOptions:
    apk: Path
    checks: tuple[str, ...] = ()
    include_secrets: bool = True


def validate(options: MobileScanOptions) -> None:
    if not options.apk.exists():
        raise MobileScanError(f"APK does not exist: {options.apk}")
    if not options.apk.is_file():
        raise MobileScanError(f"APK path is not a file: {options.apk}")
    if options.apk.suffix.lower() != ".apk":
        raise MobileScanError(
            f"{options.apk.name} is not an .apk file. An Android App Bundle (.aab) "
            "must be converted with bundletool before it can be analyzed."
        )
    unknown = [name for name in options.checks if name not in CHECK_GROUPS]
    if unknown:
        raise MobileScanError(
            f"unknown check(s): {', '.join(unknown)}. Known checks: "
            f"{', '.join(sorted(CHECK_GROUPS))}."
        )


def _read_manifest_facts(path: Path) -> tuple[dict[str, str], str]:
    """Read the manifest once, for the scan record.

    Kept separate from the adapter so a manifest that cannot be read is reported
    before an adapter runs, and so the scan record carries the package and target SDK
    even when the adapter reports no findings.
    """
    try:
        archive = open_apk(path)
    except ApkArchiveError as exc:
        raise MobileScanError(f"cannot read the APK: {exc}") from exc
    try:
        manifest = parse_manifest_bytes(read_manifest(archive))
    except ApkArchiveError as exc:
        raise MobileScanError(str(exc)) from exc
    finally:
        archive.close()

    facts = {
        "package": manifest.package or "unknown",
        "target_sdk": str(manifest.target_sdk) if manifest.target_sdk is not None else "unset",
        "min_sdk": str(manifest.min_sdk) if manifest.min_sdk is not None else "unset",
    }
    return facts, manifest.package


def execute(options: MobileScanOptions, data_dir: Path) -> tuple[OrchestrationResult, Path]:
    """Analyze an APK, persist the scan, and export the reports."""
    validate(options)

    pending_raw = data_dir / "reports" / "__pending_raw__"
    outcome = _run_scan(options, raw_root=pending_raw)

    report_dir = data_dir / "reports" / outcome.scan.scan_id
    relocate_raw_artifacts(outcome, pending_raw, report_dir / "raw")
    db = reports.open_database(data_dir)
    try:
        Orchestrator.persist(outcome, ScanRepository(db))
    finally:
        db.close()

    stored = reports.load(data_dir, outcome.scan.scan_id)
    if stored is not None:
        reports.write_metadata(stored)
        reports.export(stored, "html")
        reports.export(stored, "json")
    return outcome, report_dir


def _run_scan(options: MobileScanOptions, raw_root: Path | None = None) -> OrchestrationResult:
    """Run the APK analysis without going through the registry's target filter.

    The Android adapter is the only one that applies to an APK, and building the
    record here keeps the manifest facts in the scan even when the adapter reports
    nothing.
    """
    started = datetime.now(UTC)
    scan = Scan(
        target_type=TargetType.ANDROID_APK,
        target_display=options.apk.name,
        profile="static",
        status=ScanStatus.RUNNING,
        started_at=started,
    )

    registry = build_default_registry()
    try:
        adapter = registry.instantiate("securion-android-manifest")
    except Exception as exc:
        scan.status = ScanStatus.FAILED
        scan.finished_at = datetime.now(UTC)
        scan.limitations.append(f"securion-android-manifest: could not load - {exc}")
        return OrchestrationResult(scan=scan)

    try:
        facts, _package = _read_manifest_facts(options.apk)
        scan.environment.update(facts)
    except MobileScanError:
        # The adapter reports the reason; the record simply lacks the facts.
        pass

    outcome: AdapterResult = adapter.execute(
        {
            "path": options.apk,
            "include_secrets": options.include_secrets,
            "raw_dir": raw_root,
        }
    )

    finished = datetime.now(UTC)
    scan.tool_versions["securion-android-manifest"] = adapter.descriptor.version
    for finding in outcome.findings:
        finding.scan_id = scan.scan_id

    result = OrchestrationResult(
        scan=scan,
        findings=list(outcome.findings),
        evidence=list(outcome.evidence),
        # Dropping this would silently lose the raw summary: the report would show
        # no raw artifact and the relocation step would have nothing to move.
        artifacts=dict(outcome.raw_artifacts),
        tool_runs=[
            ToolRun(
                scan_id=scan.scan_id,
                adapter_id="securion-android-manifest",
                tool_name=adapter.descriptor.display_name,
                tool_version=adapter.descriptor.version,
                started_at=started,
                finished_at=finished,
                status=outcome.status,
                command_metadata=outcome.command,
                error_code=outcome.error_code,
                error_summary=(
                    None if outcome.status is ToolRunStatus.SUCCESS else outcome.message
                ),
            )
        ],
    )

    scan.finished_at = finished
    if outcome.status is not ToolRunStatus.SUCCESS:
        scan.status = (
            ScanStatus.FAILED
            if outcome.status in {ToolRunStatus.NOT_RUN, ToolRunStatus.ERROR}
            else ScanStatus.PARTIAL
        )
        scan.limitations.append(
            f"securion-android-manifest: {outcome.status.value} - {outcome.message}"
        )
    else:
        scan.status = ScanStatus.COMPLETED

    scan.limitations.append(
        "APK static analysis only. This says nothing about the application's backend, "
        "its runtime behaviour, or any server-side issue."
    )
    scan.summary = scan.summarize(result.findings, result.tool_runs).model_dump()
    return result


__all__ = [
    "CHECK_GROUPS",
    "MobileScanError",
    "MobileScanOptions",
    "execute",
    "relocate_raw_artifacts",
    "validate",
]
