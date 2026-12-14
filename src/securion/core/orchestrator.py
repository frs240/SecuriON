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

from securion.adapters.base import Adapter, AdapterCapability, AdapterResult
from securion.adapters.registry import AdapterRegistry, build_default_registry
from securion.core.logging import get_logger
from securion.core.provenance import stamp as stamp_findings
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


def _artifact_for(adapter_id: str, outcome: AdapterResult) -> str | None:
    """The raw artifact a finding came from, as a report-relative path.

    ``None`` when the adapter wrote nothing — a built-in check has no raw output to
    point at, and a made-up path would be worse than an absent one.
    """
    for path in outcome.raw_artifacts.values():
        return f"raw/{adapter_id}/{path.name}"
    return None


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
        adapter_options: dict[str, dict[str, object]] | None = None,
    ) -> AdapterPlan:
        """Decide which adapters to run. Unavailable engines are listed as skipped,
        never silently dropped."""
        plan = AdapterPlan()
        candidates = (
            adapter_ids if adapter_ids is not None else self.registry.for_target_type(target_type)
        )
        adapter_options = adapter_options or {}

        for adapter_id in candidates:
            try:
                adapter = self.registry.instantiate(adapter_id)
                # An adapter whose endpoint is configurable must be pointed at the
                # right one before its availability is checked, or the check races a
                # default that is not in use.
                self._apply_adapter_options(adapter, adapter_options.get(adapter_id))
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

    @staticmethod
    def _apply_adapter_options(adapter: Adapter, options: dict[str, object] | None) -> None:
        """Point an adapter at a configured endpoint before its availability check.

        Only attributes the adapter actually exposes are set, so a typo cannot write
        a stray attribute and an adapter without configurable endpoints is untouched.
        """
        if not options:
            return
        if "base_url" in options and hasattr(adapter, "base_url"):
            adapter.base_url = str(options["base_url"]).rstrip("/")
        if "api_key" in options and hasattr(adapter, "api_key"):
            adapter.api_key = str(options["api_key"])

    # -- execution ---------------------------------------------------------

    def run_web_scan(
        self,
        *,
        url: str,
        client: Any,
        profile: Any,
        source: Path | None = None,
        adapter_ids: list[str] | None = None,
        raw_root: Path | None = None,
        scan_id: str | None = None,
        assess_tls: bool = False,
        adapter_options: dict[str, dict[str, object]] | None = None,
    ) -> OrchestrationResult:
        """Assess a running web application.

        ``client`` is already bound to a policy gate; this method never constructs
        one, so there is no path here that bypasses scope enforcement.

        ``source`` optionally adds a static pass over the application's repository.
        The two surfaces are recorded as separate tool runs so a report never implies
        that a source finding was observed at runtime, or the reverse.
        """
        from securion.models import TargetType

        started = datetime.now(UTC)
        scan = Scan(
            target_type=TargetType.WEB,
            target_display=url,
            profile=getattr(profile, "value", str(profile)),
            status=ScanStatus.RUNNING,
            started_at=started,
            environment=_environment(),
        )
        if scan_id:
            scan.scan_id = scan_id

        result = OrchestrationResult(scan=scan)

        web_ids = (
            adapter_ids
            if adapter_ids is not None
            else [a for a in self.registry.for_target_type("web") if a != "pip-audit"]
        )
        plan = self.plan("web", adapter_ids=web_ids, adapter_options=adapter_options)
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
            self._run_web_adapter(
                adapter_id,
                url=url,
                client=client,
                raw_root=raw_root,
                result=result,
                extra_options=(adapter_options or {}).get(adapter_id),
            )

        if assess_tls:
            self._run_tls_probe(url=url, result=result)

        if source is not None:
            self._run_source_pass(source=source, raw_root=raw_root, result=result)

        self._finalize(result)
        scan.tool_versions.setdefault("web-client", "securion")
        return result

    def _run_web_adapter(
        self,
        adapter_id: str,
        *,
        url: str,
        client: Any,
        raw_root: Path | None,
        result: OrchestrationResult,
        extra_options: dict[str, object] | None = None,
    ) -> None:
        adapter: Adapter = self.registry.instantiate(adapter_id)
        # The options must be applied to the instance that actually runs, not only to
        # the one planning checked: a second instance left at the default endpoint
        # would scan against the wrong host.
        self._apply_adapter_options(adapter, extra_options)
        availability = adapter.check_availability()
        started = datetime.now(UTC)
        raw_dir = (raw_root / adapter_id) if raw_root else None

        request: dict[str, object] = {"url": url, "client": client, "raw_dir": raw_dir}
        if extra_options:
            request.update(extra_options)

        try:
            outcome: AdapterResult = adapter.execute(request)
        except Exception as exc:
            outcome = AdapterResult.error("ADAPTER_CRASHED", f"{type(exc).__name__}: {exc}")
            logger.exception("web adapter %s raised", adapter_id)

        result.tool_runs.append(
            ToolRun(
                scan_id=result.scan.scan_id,
                adapter_id=adapter_id,
                tool_name=adapter.descriptor.display_name,
                tool_version=availability.version,
                started_at=started,
                finished_at=datetime.now(UTC),
                status=outcome.status,
                command_metadata=outcome.command,
                error_code=outcome.error_code,
                error_summary=None if outcome.status is ToolRunStatus.SUCCESS else outcome.message,
            )
        )
        result.scan.tool_versions[adapter_id] = availability.version or "unknown"
        for finding in outcome.findings:
            finding.scan_id = result.scan.scan_id
        stamp_findings(
            outcome.findings,
            engine=adapter.descriptor.display_name,
            engine_version=availability.version,
            capabilities=adapter.descriptor.capabilities,
            active=adapter.descriptor.active,
            observed_at=datetime.now(UTC),
            target=url,
            profile=result.scan.profile,
            artifact=_artifact_for(adapter_id, outcome),
        )
        result.findings.extend(outcome.findings)
        result.evidence.extend(outcome.evidence)
        result.artifacts.update(outcome.raw_artifacts)

        if outcome.status is not ToolRunStatus.SUCCESS:
            result.scan.limitations.append(
                f"{adapter_id}: {outcome.status.value} - {outcome.message}"
            )

    def _run_tls_probe(self, *, url: str, result: OrchestrationResult) -> None:
        """Assess the TLS configuration of an https target.

        Recorded as its own tool run so the report can distinguish "the TLS probe
        ran and was clean" from "there was no TLS to probe" and from "the probe
        failed". A failed probe never suppresses the HTTP findings.
        """
        from urllib.parse import urlsplit

        from securion.net.tls import TlsProbeError, assess_tls_observation, observe_tls

        parts = urlsplit(url)
        if parts.scheme.lower() != "https":
            return

        host = parts.hostname or ""
        port = parts.port or 443
        started = datetime.now(UTC)
        try:
            observation = observe_tls(host, port)
        except (TlsProbeError, OSError) as exc:
            result.tool_runs.append(
                ToolRun(
                    scan_id=result.scan.scan_id,
                    adapter_id="tls-probe",
                    tool_name="TLS probe",
                    started_at=started,
                    finished_at=datetime.now(UTC),
                    status=ToolRunStatus.NOT_RUN,
                    error_summary=f"TLS not assessed: {exc}",
                )
            )
            result.scan.limitations.append(f"tls-probe: not run - {exc}")
            return

        outcomes = assess_tls_observation(observation)
        findings = _tls_findings(outcomes, url)
        for finding in findings:
            finding.scan_id = result.scan.scan_id
        stamp_findings(
            findings,
            engine="SecuriON TLS probe",
            engine_version=observation.version or None,
            capabilities=frozenset({AdapterCapability.WEB_PASSIVE}),
            observed_at=datetime.now(UTC),
            target=url,
            profile=result.scan.profile,
        )
        result.findings.extend(findings)

        result.tool_runs.append(
            ToolRun(
                scan_id=result.scan.scan_id,
                adapter_id="tls-probe",
                tool_name="TLS probe",
                tool_version=observation.version or None,
                started_at=started,
                finished_at=datetime.now(UTC),
                status=ToolRunStatus.SUCCESS,
                error_summary=None,
            )
        )
        result.scan.tool_versions["tls-probe"] = observation.version or "unknown"
        result.scan.environment["tls"] = (
            f"{observation.version} / {observation.cipher} (verified={observation.verified})"
        )

    def _run_source_pass(
        self, *, source: Path, raw_root: Path | None, result: OrchestrationResult
    ) -> None:
        """Add static analysis of the web application's own repository."""
        from securion.adapters.semgrep import SemgrepAdapter

        adapter = SemgrepAdapter()
        availability = adapter.check_availability()
        if not availability.is_available:
            result.tool_runs.append(
                ToolRun(
                    scan_id=result.scan.scan_id,
                    adapter_id="semgrep",
                    tool_name="Semgrep",
                    status=ToolRunStatus.NOT_RUN,
                    error_summary=availability.reason,
                )
            )
            result.scan.limitations.append(
                f"semgrep (source pass): not run - {availability.reason}"
            )
            return

        started = datetime.now(UTC)
        raw_dir = (raw_root / "semgrep-source") if raw_root else None
        try:
            outcome = adapter.execute({"path": source, "raw_dir": raw_dir})
        except Exception as exc:
            outcome = AdapterResult.error("SOURCE_PASS_FAILED", f"{type(exc).__name__}: {exc}")

        result.tool_runs.append(
            ToolRun(
                scan_id=result.scan.scan_id,
                adapter_id="semgrep-source",
                tool_name="Semgrep (source pass)",
                tool_version=availability.version,
                started_at=started,
                finished_at=datetime.now(UTC),
                status=outcome.status,
                command_metadata=outcome.command,
                error_code=outcome.error_code,
                error_summary=None if outcome.status is ToolRunStatus.SUCCESS else outcome.message,
            )
        )
        result.scan.tool_versions["semgrep-source"] = availability.version or "unknown"
        for finding in outcome.findings:
            finding.scan_id = result.scan.scan_id
        stamp_findings(
            outcome.findings,
            engine="Semgrep (source pass)",
            engine_version=availability.version,
            capabilities=adapter.descriptor.capabilities,
            active=adapter.descriptor.active,
            observed_at=datetime.now(UTC),
            target=source.as_posix(),
            profile=result.scan.profile,
            artifact=_artifact_for("semgrep-source", outcome),
        )
        result.findings.extend(outcome.findings)
        result.evidence.extend(outcome.evidence)
        result.artifacts.update(outcome.raw_artifacts)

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
            stamp_findings(
                outcome.findings,
                engine=descriptor.display_name,
                engine_version=availability.version,
                capabilities=descriptor.capabilities,
                active=descriptor.active,
                observed_at=finished,
                target=path.as_posix(),
                profile=result.scan.profile,
                artifact=_artifact_for(adapter_id, outcome),
            )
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


def _tls_findings(outcomes: list[Any], url: str) -> list[Finding]:
    """Convert TLS check outcomes into the common finding model."""
    from securion.adapters.web_passive import findings_to_findings

    return findings_to_findings(outcomes, url)
