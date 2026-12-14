"""Android APK assessment service (Phase 4).

Local and static: the APK is read, never executed, and never uploaded.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

from securion.adapters.base import AdapterResult
from securion.adapters.registry import build_default_registry
from securion.android.apk import ApkArchiveError, open_apk, read_manifest
from securion.android.manifest import parse_manifest_bytes
from securion.core.orchestrator import OrchestrationResult, Orchestrator
from securion.core.provenance import stamp as stamp_findings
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
    #: Also run the MobSF adapter, if a local server is reachable. Off by default:
    #: it needs a running server, and the built-in manifest analysis needs nothing.
    use_mobsf: bool = False
    mobsf_base_url: str | None = None
    #: Consent to send the APK to a MobSF instance that is not on loopback.
    allow_remote_mobsf: bool = False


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
    if options.allow_remote_mobsf and not options.use_mobsf:
        raise MobileScanError(
            "--allow-remote-mobsf has no effect without --mobsf; it only consents to "
            "sending the APK to a non-loopback MobSF instance."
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

    mobsf_run = _run_mobsf(options, raw_root=raw_root) if options.use_mobsf else None

    finished = datetime.now(UTC)
    scan.tool_versions["securion-android-manifest"] = adapter.descriptor.version
    for finding in outcome.findings:
        finding.scan_id = scan.scan_id
    stamp_findings(
        outcome.findings,
        engine=adapter.descriptor.display_name,
        engine_version=adapter.descriptor.version,
        capabilities=adapter.descriptor.capabilities,
        active=adapter.descriptor.active,
        observed_at=finished,
        target=options.apk.name,
        profile=scan.profile,
    )

    findings = list(outcome.findings)
    evidence = list(outcome.evidence)
    artifacts = dict(outcome.raw_artifacts)
    tool_runs = [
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
            error_summary=(None if outcome.status is ToolRunStatus.SUCCESS else outcome.message),
        )
    ]

    if mobsf_run is not None:
        mobsf_outcome = mobsf_run.result
        for finding in mobsf_outcome.findings:
            finding.scan_id = scan.scan_id
        mobsf_adapter = _describe_or_none("mobsf")
        if mobsf_adapter is not None:
            stamp_findings(
                mobsf_outcome.findings,
                engine=mobsf_adapter.display_name,
                engine_version=mobsf_run.tool_version,
                capabilities=mobsf_adapter.capabilities,
                active=mobsf_adapter.active,
                observed_at=datetime.now(UTC),
                target=options.apk.name,
                profile=scan.profile,
            )
        findings.extend(mobsf_outcome.findings)
        evidence.extend(mobsf_outcome.evidence)
        artifacts.update(mobsf_outcome.raw_artifacts)
        scan.tool_versions["mobsf"] = mobsf_run.tool_version or "unknown"
        tool_runs.append(
            ToolRun(
                scan_id=scan.scan_id,
                adapter_id="mobsf",
                tool_name=mobsf_run.tool_name,
                tool_version=mobsf_run.tool_version,
                started_at=started,
                finished_at=datetime.now(UTC),
                status=mobsf_outcome.status,
                command_metadata=mobsf_outcome.command,
                error_code=mobsf_outcome.error_code,
                error_summary=(
                    None if mobsf_outcome.status is ToolRunStatus.SUCCESS else mobsf_outcome.message
                ),
            )
        )
        if mobsf_outcome.status is not ToolRunStatus.SUCCESS:
            scan.limitations.append(
                f"mobsf: {mobsf_outcome.status.value} - {mobsf_outcome.message}"
            )

    result = OrchestrationResult(
        scan=scan,
        findings=findings,
        evidence=evidence,
        # Dropping this would silently lose the raw summary: the report would show
        # no raw artifact and the relocation step would have nothing to move.
        artifacts=artifacts,
        tool_runs=tool_runs,
    )

    scan.finished_at = finished
    failed_statuses = {ToolRunStatus.NOT_RUN, ToolRunStatus.ERROR}
    statuses = {run.status for run in tool_runs}
    if statuses <= failed_statuses:
        # Nothing ran at all: that is a failed scan, never a clean one.
        scan.status = ScanStatus.FAILED
    elif statuses & {ToolRunStatus.ERROR, ToolRunStatus.TIMEOUT, ToolRunStatus.PARTIAL}:
        scan.status = ScanStatus.PARTIAL
    elif ToolRunStatus.NOT_RUN in statuses:
        # Some tests ran, some did not: the report must say so rather than claim a
        # complete assessment.
        scan.status = ScanStatus.PARTIAL
    else:
        scan.status = ScanStatus.COMPLETED

    if outcome.status is not ToolRunStatus.SUCCESS:
        scan.limitations.append(
            f"securion-android-manifest: {outcome.status.value} - {outcome.message}"
        )

    scan.limitations.append(
        "APK static analysis only. This says nothing about the application's backend, "
        "its runtime behaviour, or any server-side issue."
    )
    scan.summary = scan.summarize(result.findings, result.tool_runs).model_dump()
    return result


def _describe_or_none(adapter_id: str) -> Any:
    """An adapter descriptor, or ``None`` when the adapter cannot be loaded.

    Used to stamp provenance on findings that were produced by an adapter instance the
    caller no longer holds. A descriptor is static data, so reading it is cheap and
    cannot fail in a new way.
    """
    try:
        return build_default_registry().get(adapter_id).describe()
    except Exception:
        return None


class MobsfRun(NamedTuple):
    """What the MobSF adapter produced, reduced to what the scan record needs."""

    result: AdapterResult
    tool_name: str
    tool_version: str | None


def _run_mobsf(options: MobileScanOptions, *, raw_root: Path | None) -> MobsfRun:
    """Run the MobSF adapter. A load failure is a NOT_RUN result, never an exception."""
    registry = build_default_registry()
    try:
        adapter = registry.instantiate("mobsf")
    except Exception as exc:
        return MobsfRun(
            result=AdapterResult.not_run(f"mobsf adapter could not be loaded: {exc}"),
            tool_name="MobSF (unavailable)",
            tool_version=None,
        )

    request: dict[str, object] = {
        "path": options.apk,
        "raw_dir": (raw_root / "mobsf") if raw_root else None,
        "allow_remote": options.allow_remote_mobsf,
    }
    if options.mobsf_base_url:
        request["base_url"] = options.mobsf_base_url
    # Read the version before executing: `execute` performs its own health check, and
    # asking again afterwards would be a second round trip for a value that cannot
    # have changed.
    tool_version = adapter.check_availability().version
    return MobsfRun(
        result=adapter.execute(request),
        tool_name=adapter.descriptor.display_name,
        tool_version=tool_version,
    )


# -- Android source ----------------------------------------------------------


@dataclass(frozen=True)
class MobileSourceOptions:
    path: Path
    profile: str = "static"


def validate_source(options: MobileSourceOptions) -> None:
    if not options.path.exists():
        raise MobileScanError(f"source path does not exist: {options.path}")
    if not options.path.is_dir():
        raise MobileScanError(f"source path is not a directory: {options.path}")
    if options.profile != "static":
        raise MobileScanError(
            f"Android source analysis is 'static' only; got profile {options.profile!r}"
        )


def execute_source(
    options: MobileSourceOptions, data_dir: Path
) -> tuple[OrchestrationResult, Path]:
    """Analyze an Android source tree with the Java/Kotlin rule pack."""
    validate_source(options)

    started = datetime.now(UTC)
    scan = Scan(
        target_type=TargetType.ANDROID_SOURCE,
        target_display=str(options.path),
        profile="static",
        status=ScanStatus.RUNNING,
        started_at=started,
        environment={"path": str(options.path)},
    )

    registry = build_default_registry()
    try:
        adapter = registry.instantiate("securion-android-source")
    except Exception as exc:
        scan.status = ScanStatus.FAILED
        scan.finished_at = datetime.now(UTC)
        scan.limitations.append(f"securion-android-source: could not load - {exc}")
        return OrchestrationResult(scan=scan), data_dir / "reports" / scan.scan_id

    pending_raw = data_dir / "reports" / "__pending_raw__"
    outcome: AdapterResult = adapter.execute({"path": options.path, "raw_dir": pending_raw})

    availability = adapter.check_availability()
    finished = datetime.now(UTC)
    scan.tool_versions["securion-android-source"] = (
        availability.version or adapter.descriptor.version
    )
    for finding in outcome.findings:
        finding.scan_id = scan.scan_id
    stamp_findings(
        outcome.findings,
        engine=adapter.descriptor.display_name,
        engine_version=availability.version,
        capabilities=adapter.descriptor.capabilities,
        active=adapter.descriptor.active,
        observed_at=finished,
        target=options.path.as_posix(),
        profile=scan.profile,
    )

    result = OrchestrationResult(
        scan=scan,
        findings=list(outcome.findings),
        evidence=list(outcome.evidence),
        artifacts=dict(outcome.raw_artifacts),
        tool_runs=[
            ToolRun(
                scan_id=scan.scan_id,
                adapter_id="securion-android-source",
                tool_name=adapter.descriptor.display_name,
                tool_version=availability.version,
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

    report_dir = data_dir / "reports" / scan.scan_id
    relocate_raw_artifacts(result, pending_raw, report_dir / "raw")

    scan.finished_at = finished
    if outcome.status is ToolRunStatus.SUCCESS:
        scan.status = ScanStatus.COMPLETED
    elif outcome.status is ToolRunStatus.PARTIAL:
        scan.status = ScanStatus.PARTIAL
    else:
        scan.status = ScanStatus.FAILED
        scan.limitations.append(
            f"securion-android-source: {outcome.status.value} - {outcome.message}"
        )

    scan.limitations.append(
        "Android source analysis only. Manifest configuration is reported by the APK "
        "analysis, and neither covers runtime behaviour or the application's backend."
    )
    scan.summary = scan.summarize(result.findings, result.tool_runs).model_dump()

    db = reports.open_database(data_dir)
    try:
        Orchestrator.persist(result, ScanRepository(db))
    finally:
        db.close()

    stored = reports.load(data_dir, scan.scan_id)
    if stored is not None:
        reports.write_metadata(stored)
        reports.export(stored, "html")
        reports.export(stored, "json")
    return result, report_dir


__all__ = [
    "CHECK_GROUPS",
    "MobileScanError",
    "MobileScanOptions",
    "MobileSourceOptions",
    "execute",
    "execute_source",
    "relocate_raw_artifacts",
    "validate",
    "validate_source",
]
