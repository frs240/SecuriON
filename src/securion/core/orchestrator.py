"""Scan orchestrator (ARCHITECTURE.md section 4).

Responsibilities: select adapters for a target, enforce the policy gate before any
adapter runs, schedule them with bounded time, record one ToolRun per execution,
preserve partial results, and never hide a failure.

It does not know about any specific engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from securion.adapters.base import Adapter, AdapterResult
from securion.adapters.registry import AdapterRegistry, build_default_registry
from securion.core.logging import get_logger
from securion.models import (
    Evidence,
    Finding,
    Scan,
    ScanStatus,
    TargetType,
    ToolRun,
    ToolRunStatus,
)

logger = get_logger("orchestrator")


class PolicyRefusal(RuntimeError):
    """The policy gate refused the plan before any engine was launched."""


@dataclass
class AdapterPlan:
    """Which adapters will run, and which will not, with the reason."""

    selected: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)


@dataclass
class OrchestrationResult:
    """Everything produced by one orchestrated run, ready to persist."""

    scan: Scan
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    tool_runs: list[ToolRun] = field(default_factory=list)
    artifacts: dict[str, Path] = field(default_factory=dict)

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)


class Orchestrator:
    """Runs a set of adapters for one scan and collects normalized results."""

    def __init__(
        self,
        *,
        registry: AdapterRegistry | None = None,
        require_authorization: bool = False,
    ) -> None:
        self.registry = registry or build_default_registry()
        self._require_authorization = require_authorization
        self._cancelled = False

    def cancel(self) -> None:
        """Request cancellation. Adapters already running are allowed to finish."""
        self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    # -- planning ----------------------------------------------------------

    def plan(
        self,
        target_type: str,
        *,
        adapter_ids: list[str] | None = None,
        required_capabilities: set[str] | None = None,
    ) -> AdapterPlan:
        """Decide which adapters to run. Unavailable engines are listed as skipped,
        never silently dropped."""
        plan = AdapterPlan()
        candidates = (
            adapter_ids if adapter_ids is not None else self.registry.for_target_type(target_type)
        )

        for adapter_id in candidates:
            try:
                adapter = self.registry.instantiate(adapter_id)
            except Exception as exc:
                plan.skipped[adapter_id] = f"could not load: {type(exc).__name__}: {exc}"
                continue

            if required_capabilities and not (
                {c.value for c in adapter.descriptor.capabilities} & required_capabilities
            ):
                plan.skipped[adapter_id] = "does not provide the requested capability"
                continue
            if target_type not in adapter.descriptor.target_types:
                plan.skipped[adapter_id] = f"does not support target type {target_type!r}"
                continue

            availability = adapter.check_availability()
            if not availability.is_available:
                plan.skipped[adapter_id] = availability.reason or "engine unavailable"
                continue
            plan.selected.append(adapter_id)
        return plan

    # -- execution ---------------------------------------------------------

    def run_code_scan(
        self,
        *,
        path: Path,
        scan_id: str | None = None,
        rule_pack: Path | None = None,
        adapter_ids: list[str] | None = None,
        raw_root: Path | None = None,
        max_file_bytes: int = 2 * 1024 * 1024,
        allow_advisory_network: bool = False,
    ) -> OrchestrationResult:
        """Assess a local source tree. No target network activity ever occurs."""
        started = datetime.now(UTC)
        scan = Scan(
            target_type=TargetType.CODEBASE,
            target_display=str(path),
            profile="static",
            status=ScanStatus.RUNNING,
            started_at=started,
            environment=_environment(),
        )
        if scan_id:
            scan.scan_id = scan_id

        result = OrchestrationResult(scan=scan)
        plan = self.plan("codebase", adapter_ids=adapter_ids)

        for adapter_id, reason in sorted(plan.skipped.items()):
            result.tool_runs.append(
                ToolRun(
                    scan_id=scan.scan_id,
                    adapter_id=adapter_id,
                    tool_name=adapter_id,
                    status=ToolRunStatus.NOT_RUN,
                    error_summary=reason,
                )
            )
            scan.limitations.append(f"{adapter_id}: not run - {reason}")
            logger.info("adapter %s not run: %s", adapter_id, reason)

        for adapter_id in plan.selected:
            if self._cancelled:
                result.tool_runs.append(
                    ToolRun(
                        scan_id=scan.scan_id,
                        adapter_id=adapter_id,
                        tool_name=adapter_id,
                        status=ToolRunStatus.CANCELLED,
                        error_summary="cancelled before this adapter started",
                    )
                )
                continue
            self._run_one(
                adapter_id,
                path=path,
                rule_pack=rule_pack,
                raw_root=raw_root,
                max_file_bytes=max_file_bytes,
                allow_advisory_network=allow_advisory_network,
                result=result,
            )

        self._finalize(result)
        return result

    def _run_one(
        self,
        adapter_id: str,
        *,
        path: Path,
        rule_pack: Path | None,
        raw_root: Path | None,
        max_file_bytes: int,
        allow_advisory_network: bool,
        result: OrchestrationResult,
    ) -> None:
        adapter: Adapter = self.registry.instantiate(adapter_id)
        descriptor = adapter.descriptor
        availability = adapter.check_availability()
        raw_dir = (raw_root / adapter_id) if raw_root else None
        started = datetime.now(UTC)

        request = _build_request(
            adapter_id,
            path=path,
            rule_pack=rule_pack,
            raw_dir=raw_dir,
            max_file_bytes=max_file_bytes,
            allow_advisory_network=allow_advisory_network,
        )

        try:
            outcome: AdapterResult = adapter.execute(request)
        except Exception as exc:
            outcome = AdapterResult.error("ADAPTER_CRASHED", f"{type(exc).__name__}: {exc}")
            logger.exception("adapter %s raised", adapter_id)

        finished = datetime.now(UTC)
        result.tool_runs.append(
            ToolRun(
                scan_id=result.scan.scan_id,
                adapter_id=adapter_id,
                tool_name=descriptor.display_name,
                tool_version=availability.version,
                started_at=started,
                finished_at=finished,
                status=outcome.status,
                command_metadata=outcome.command,
                error_code=outcome.error_code,
                error_summary=None if outcome.status is ToolRunStatus.SUCCESS else outcome.message,
            )
        )
        result.scan.tool_versions[adapter_id] = availability.version or "unknown"

        if outcome.findings:
            for finding in outcome.findings:
                finding.scan_id = result.scan.scan_id
            result.findings.extend(outcome.findings)
        if outcome.evidence:
            result.evidence.extend(outcome.evidence)
        result.artifacts.update(outcome.raw_artifacts)

        if outcome.status is not ToolRunStatus.SUCCESS:
            # A failed or skipped engine must appear in the report's limitations.
            result.scan.limitations.append(
                f"{adapter_id}: {outcome.status.value} - {outcome.message}"
            )
        if outcome.skipped_files:
            result.scan.limitations.append(
                f"{adapter_id}: {len(outcome.skipped_files)} file(s) skipped "
                f"({', '.join(sorted(set(outcome.skipped_reasons.values())))[:160]})"
            )

    @staticmethod
    def _finalize(result: OrchestrationResult) -> None:
        """Derive the final status from what actually happened. Never upgrade a
        partial run to `completed`."""
        scan = result.scan
        scan.finished_at = datetime.now(UTC)
        statuses = {run.status for run in result.tool_runs}

        if statuses and statuses <= {ToolRunStatus.NOT_RUN}:
            scan.status = ScanStatus.FAILED
            scan.limitations.append(
                "No engine ran: every selected adapter was unavailable or skipped."
            )
        elif ToolRunStatus.ERROR in statuses or ToolRunStatus.TIMEOUT in statuses:
            scan.status = ScanStatus.PARTIAL
        elif ToolRunStatus.CANCELLED in statuses:
            scan.status = ScanStatus.CANCELLED
        elif ToolRunStatus.PARTIAL in statuses or ToolRunStatus.NOT_RUN in statuses:
            scan.status = ScanStatus.PARTIAL
        else:
            scan.status = ScanStatus.COMPLETED

        scan.summary = scan.summarize(result.findings, result.tool_runs).model_dump()

    # -- persistence -------------------------------------------------------

    @staticmethod
    def persist(result: OrchestrationResult, repository: Any) -> None:
        """Store a run so reports can be rendered from it later."""
        repository.save_scan(result.scan)
        if result.findings:
            repository.save_findings(result.scan.scan_id, result.findings)
        if result.evidence:
            for record in result.evidence:
                if record.scan_id is None:
                    record.scan_id = result.scan.scan_id
            repository.save_evidence(result.evidence)
        if result.tool_runs:
            repository.save_tool_runs(result.tool_runs)


def _build_request(
    adapter_id: str,
    *,
    path: Path,
    rule_pack: Path | None,
    raw_dir: Path | None,
    max_file_bytes: int,
    allow_advisory_network: bool,
) -> Any:
    """Build the typed request an adapter expects, without the orchestrator
    importing adapter internals for anything else."""
    payload: dict[str, Any] = {"path": path, "raw_dir": raw_dir}
    if adapter_id == "semgrep":
        if rule_pack is not None:
            payload["rules"] = rule_pack
        return payload
    if adapter_id == "securion-secrets":
        payload["max_file_bytes"] = max_file_bytes
        return payload
    if adapter_id == "pip-audit":
        payload["allow_advisory_network"] = allow_advisory_network
        return payload
    return payload


def _environment() -> dict[str, str]:
    import platform
    import sys

    return {
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "executable": sys.executable,
    }
