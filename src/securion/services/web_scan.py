"""Web assessment service: authorization first, then a passive scan.

The ordering is the point. Scope is loaded and validated, the profile is checked
against it, and only then is an HTTP client built — so a refused scan never opens a
socket.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from securion.core.orchestrator import OrchestrationResult, Orchestrator
from securion.core.scope import PolicyGate, PolicyViolation, Profile, Scope
from securion.net.http_client import HttpClient
from securion.services import reports
from securion.services.code_scan import relocate_raw_artifacts
from securion.storage.repository import ScanRepository


class WebScanError(ValueError):
    """Input or policy problem that prevents a scan. Reported as exit 2."""


@dataclass(frozen=True)
class WebScanOptions:
    url: str
    scope_path: Path
    profile: str = "passive"
    source: Path | None = None
    confirm_authorized: bool = False
    adapters: tuple[str, ...] = ()
    #: Run the TLS probe. Only meaningful for an https target; recorded as NOT_RUN
    #: (never as a pass) when it cannot complete.
    tls: bool = False
    #: Base URL of a running ZAP daemon, when the ZAP adapter is selected.
    zap_url: str | None = None
    #: ZAP API key, if the daemon requires one.
    zap_api_key: str | None = None
    #: Credentials for the two-identity access-control comparison (WEB-B). Supplied by
    #: the operator, never by SecuriON, and read-only: no identifier is guessed.
    identities_path: Path | None = None


ALLOWED_PROFILES = (Profile.PASSIVE, Profile.STANDARD)


def validate(options: WebScanOptions) -> tuple[Scope, Profile]:
    """Resolve the scope and confirm the profile is allowed. No network work."""
    try:
        scope = Scope.from_file(options.scope_path)
    except ValueError as exc:
        raise WebScanError(f"invalid scope: {exc}") from exc

    try:
        profile = Profile(options.profile)
    except ValueError as exc:
        allowed = ", ".join(p.value for p in ALLOWED_PROFILES)
        raise WebScanError(
            f"unknown profile {options.profile!r}; web assessment supports: {allowed}"
        ) from exc

    if profile not in ALLOWED_PROFILES:
        raise WebScanError(
            f"profile {profile.value!r} is not supported for web assessment; "
            f"use one of: {', '.join(p.value for p in ALLOWED_PROFILES)}"
        )

    gate = PolicyGate(scope)
    try:
        gate.require_network_allowed(profile)
        gate.check_url(options.url)
    except PolicyViolation as exc:
        raise WebScanError(str(exc)) from exc

    # `--confirm-authorized` acknowledges intent; it never bypasses a scope check.
    if profile is Profile.STANDARD and not options.confirm_authorized:
        raise WebScanError(
            "profile 'standard' requires --confirm-authorized to acknowledge that you "
            "are authorized to test this target. The scope is still enforced."
        )

    if options.source is not None and not options.source.is_dir():
        raise WebScanError(f"source path is not a directory: {options.source}")

    return scope, profile


def execute(
    options: WebScanOptions, data_dir: Path
) -> tuple[OrchestrationResult, Path, list[dict[str, Any]]]:
    """Run a web scan, persist it, and export the reports.

    Returns the result, its report directory, and the request audit log. The audit
    log is returned rather than rebuilt because only the client that issued the
    requests knows what they were; a reconstructed log would be empty and would
    misrepresent a scan as having made no requests.
    """
    scope, profile = validate(options)

    # A fresh gate and client per scan: budget and audit state belong to the run.
    gate = PolicyGate(scope)
    client = HttpClient(gate, profile=profile, timeout=10.0)

    pending_raw = data_dir / "reports" / "__pending_raw__"
    orchestrator = Orchestrator()
    # Adapter-specific settings travel with the request rather than being read from
    # global state, so two adapters never share an endpoint by accident.
    adapter_options: dict[str, dict[str, object]] = {}
    if options.zap_url or options.zap_api_key:
        adapter_options["zap"] = {
            k: v
            for k, v in (
                ("base_url", options.zap_url),
                ("api_key", options.zap_api_key),
            )
            if v
        }

    identity_comparison = None
    if options.identities_path is not None:
        identity_comparison = _run_identity_comparison(
            options.identities_path, client=client, gate=gate
        )

    result = orchestrator.run_web_scan(
        url=options.url,
        client=client,
        profile=profile,
        source=options.source,
        adapter_ids=list(options.adapters) or None,
        raw_root=pending_raw,
        assess_tls=options.tls,
        adapter_options=adapter_options,
    )

    if identity_comparison is not None:
        _attach_identity_result(result, identity_comparison)

    report_dir = data_dir / "reports" / result.scan.scan_id
    relocate_raw_artifacts(result, pending_raw, report_dir / "raw")

    db = reports.open_database(data_dir)
    try:
        Orchestrator.persist(result, ScanRepository(db))
    finally:
        db.close()

    stored = reports.load(data_dir, result.scan.scan_id)
    if stored is not None:
        reports.write_metadata(stored)
        reports.export(stored, "html")
        reports.export(stored, "json")

    result.scan.audit_log = audit_payload(client)  # type: ignore[attr-defined]
    return result, report_dir, audit_payload(client)


def _run_identity_comparison(path: Path, *, client: HttpClient, gate: PolicyGate) -> Any:
    """Load and run the two-identity comparison, or refuse before any request.

    A bad file is a user error and must not cost a single request: the file is parsed
    and validated first, and only then is the client used.
    """
    from securion.net.identity import compare_identities, load_identities

    try:
        identity_set = load_identities(path.expanduser().resolve())
    except ValueError as exc:
        raise WebScanError(str(exc)) from exc

    # Both identities must be inside the operator's scope. A credential for a host the
    # scope does not authorise is a mistake, and sending it would be the wrong one.
    try:
        for url in identity_set.urls:
            gate.check_url(url)
    except PolicyViolation as exc:
        raise WebScanError(f"identity comparison url is out of scope: {exc}") from exc

    return compare_identities(identity_set, client=client)


def _attach_identity_result(result: Any, comparison: Any) -> None:
    """Turn the comparison into findings and a limitation the report shows."""
    from securion.models import Finding

    for entry in comparison.findings:
        finding = Finding(
            title=entry.title,
            description=entry.detail,
            recommendation=entry.recommendation,
            category=entry.category,
            sub_category="identity-comparison",
            asset_id=entry.url,
            location=entry.url,
            severity=entry.severity,
            confidence=entry.confidence,
            validation_status=entry.validation,
            source_adapter="securion-identity-compare",
            source_rule_id=entry.rule_id,
            cwe_ids=["CWE-639: Authorization Bypass Through User-Controlled Key"],
        )
        result.findings.append(finding)

    for note in comparison.notes:
        result.scan.limitations.append(f"identity comparison: {note}")

    result.scan.limitations.append(
        "Identity comparison: two identities were compared against the URLs supplied. "
        "A differing response is an observation; whether it breaks the business rule is "
        "for a reviewer to decide. Response bodies are hashed, never recorded."
    )
    result.scan.environment["identity_comparison"] = (
        f"{len(comparison.identity_set.identities)} identities, "
        f"{len(comparison.identity_set.urls)} url(s)"
    )


def audit_payload(client: HttpClient) -> list[dict[str, Any]]:
    """The request log, safe to place in a report: no header values."""
    return [
        {
            "method": entry.method,
            "url": entry.url,
            "status": entry.status,
            "elapsed_seconds": round(entry.elapsed_seconds, 3),
            "redirect_hops": entry.redirect_hops,
        }
        for entry in client.audit_log
    ]


__all__ = [
    "WebScanError",
    "WebScanOptions",
    "audit_payload",
    "execute",
    "validate",
]
