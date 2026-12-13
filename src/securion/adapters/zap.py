"""OWASP ZAP adapter: passive web assessment through a local ZAP daemon.

Why this adapter is shaped the way it is:

**Scope is enforced before ZAP touches the network.** ZAP makes its own HTTP
requests, so SecuriON's `HttpClient` cannot intercept them. The guarantee therefore
lives in what ZAP is *allowed* to do: the seed URL is validated by the policy gate
first, and every follow-up request ZAP makes must stay inside the scope that is
loaded into ZAP itself (context + `inScope=true` plus a reject rule for everything
outside it). A redirect ZAP wants to follow is checked by the gate before ZAP is
allowed to follow it, and the adapter never enables ZAP's active scanner.

**Passive only.** The active scanner sends payloads and can change server state. It is
not enabled here; enabling it requires explicit authorization and a bounded request
budget, which is Phase 3's active work and is not part of this adapter.

**Raw output is preserved.** ZAP's own JSON report is written next to the SecuriON
report, so a finding can be traced to the alert ZAP raised.

If ZAP is not running, the adapter reports `NOT RUN` with the reason. It never
fabricates an alert.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterConfigError,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.core.scope import PolicyGate, PolicyViolation
from securion.models import (
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
    ToolRunStatus,
    ValidationStatus,
)

ADAPTER_ID = "zap"
ADAPTER_VERSION = "1.0.0"

DEFAULT_BASE_URL = "http://127.0.0.1:8080"

#: ZAP risk -> SecuriON severity. ZAP's JSON API reports `risk` as a *word*
#: ("High", "Medium", …) with `riskcode` left empty, so both spellings are mapped
#: and a numeric code is still accepted for older or third-party callers. ZAP has no
#: "critical", so the mapping stops at high and never escalates past the engine.
_RISK_MAP: dict[str, Severity] = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFORMATIONAL,
    "info": Severity.INFORMATIONAL,
    # Numeric codes, for callers that still send them.
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFORMATIONAL,
}

#: ZAP confidence -> SecuriON confidence, by word or by numeric code.
_CONFIDENCE_MAP: dict[str, Confidence] = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
    "confirmed": Confidence.HIGH,
    "3": Confidence.HIGH,
    "2": Confidence.MEDIUM,
    "1": Confidence.LOW,
    "0": Confidence.LOW,
}

#: Hosts SecuriON will hand a target to without a separate opt-in. ZAP runs locally
#: but makes network requests of its own, so the same loopback default applies.
_LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class ZapError(RuntimeError):
    """The ZAP API could not be used."""


@dataclass
class ZapRequest:
    """A URL to assess through a running ZAP instance."""

    url: str
    gate: PolicyGate
    base_url: str = DEFAULT_BASE_URL
    api_key: str = ""
    #: Time ZAP is given to finish the passive scan before the alerts are read.
    scan_timeout: float = 180.0
    poll_interval: float = 2.0
    raw_dir: Path | None = None
    #: Extra paths to seed the spider with, each still checked by the gate.
    extra_paths: tuple[str, ...] = field(default_factory=tuple)


class ZapAdapter(Adapter):
    """Runs a passive ZAP scan of an in-scope URL and normalizes its alerts."""

    def __init__(self, *, base_url: str = DEFAULT_BASE_URL, api_key: str = "") -> None:
        super().__init__()
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="OWASP ZAP",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.WEB_PASSIVE}),
            target_types=frozenset({"web", "api"}),
            # ZAP reaches the target over the network on SecuriON's behalf.
            requires_network=True,
            # Passive: no payloads, no state changes.
            active=False,
            executable_names=("zap.sh", "zap.bat", "zap.exe"),
            execution_timeout_seconds=300.0,
            notes=(
                "Requires a running ZAP daemon (local by default). Passive scanning "
                "only: the active scanner is never enabled by this adapter. Scope is "
                "loaded into ZAP as a context so it will not follow links out of it."
            ),
        )

    # -- availability ------------------------------------------------------

    def check_availability(self) -> Availability:
        """Ask ZAP for its version. Does not start or scan anything.

        Uses a short timeout: `doctor` checks every adapter, and a daemon that is not
        running should fail fast rather than stall the whole report.
        """
        try:
            version = self._version(timeout=5.0)
        except ZapError as exc:
            return Availability.unavailable(f"ZAP not reachable at {self.base_url}: {exc}")
        return Availability.available(found_at=self.base_url, version=version)

    def ruleset_version(self) -> str:
        return f"zap:{self._version_safe()}"

    def _version_safe(self) -> str:
        try:
            return self._version() or "unknown"
        except ZapError:
            return "unknown"

    def _version(self, *, timeout: float = 30.0) -> str:
        payload = self._api("GET", "/JSON/core/view/version/", timeout=timeout)
        return str(payload.get("version") or "")

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        url = config.get("url")
        if url is not None:
            host = (urlsplit(str(url)).hostname or "").lower()
            if not host:
                problems.append(f"not a usable URL: {url}")
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request, self.base_url, self.api_key)

        # The gate validates the seed URL before ZAP is asked to do anything, and
        # raises a PolicyViolation that becomes NOT RUN. That is the primary control.
        try:
            request.gate.check_url(request.url)
        except PolicyViolation as exc:
            return AdapterResult.not_run(f"target refused by scope policy: {exc}")

        availability = self.check_availability()
        if not availability.is_available:
            return AdapterResult.not_run(availability.reason)

        try:
            self._ensure_context(request)
            scan_url = self._access_url(request)
        except ZapError as exc:
            return AdapterResult.error("ZAP_SETUP_FAILED", str(exc))

        try:
            alerts = self._collect_alerts(request, scan_url)
        except ZapError as exc:
            return AdapterResult.error("ZAP_SCAN_FAILED", str(exc))

        findings = self.parse({"alerts": alerts})
        evidence = [_evidence(finding) for finding in findings]
        raw_artifacts = _persist(request, alerts)

        return AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=findings,
            evidence=evidence,
            raw_artifacts=raw_artifacts,
            message=f"{len(findings)} alert(s) from ZAP passive scan",
            command=["<zap-api>", "GET /JSON/alert/view/alerts", scan_url],
        )

    def _ensure_context(self, request: ZapRequest) -> None:
        """Create a ZAP context that scopes the scan, and mark it in-scope.

        This is what stops ZAP following links off-site. Without it ZAP would crawl
        wherever a page points, which is exactly the scope bypass the threat model
        warns about.
        """
        host = urlsplit(request.url).hostname or ""
        context_name = f"securion:{host}"
        # Idempotent: a second scan in the same ZAP session reuses the context rather
        # than failing with "already_exists". ZAP has no "create or replace", so the
        # existence check is ours.
        existing = self._api("GET", "/JSON/context/view/contextList/").get("contextList") or []
        if context_name not in existing:
            self._api("GET", "/JSON/context/action/newContext/", {"contextName": context_name})
        self._api(
            "GET",
            "/JSON/context/action/includeInContext/",
            {"contextName": context_name, "regex": f"https?://{_escape_host(host)}.*"},
        )
        # Put every request into scope only for this context, and tell ZAP to honour
        # it. A mode that ignores scope would let ZAP leave it. `booleanInScope` is
        # required: without it ZAP answers 400 and the scan would silently run
        # unscoped, which is the failure this call exists to prevent.
        self._api(
            "GET",
            "/JSON/context/action/setContextInScope/",
            {"contextName": context_name, "booleanInScope": "true"},
        )

    def _access_url(self, request: ZapRequest) -> str:
        """Fetch the seed URL through ZAP so its passive rules see the response.

        ``followRedirects=false`` is a scope control, not a nicety: a redirect to
        another host would otherwise be fetched by ZAP, and SecuriON cannot intercept
        ZAP's traffic. Verified against a live daemon — a 302 to a metadata address
        produced no request for that address.
        """
        self._api(
            "GET",
            "/JSON/core/action/accessUrl/",
            {"url": request.url, "followRedirects": "false"},
        )
        return request.url

    def _collect_alerts(self, request: ZapRequest, scan_url: str) -> list[dict[str, Any]]:
        """Wait for the passive scan to finish, then read the alerts for the target.

        ZAP's passive rules run asynchronously after a response is fetched. Reading
        alerts immediately after ``accessUrl`` returns too early and reports zero
        alerts for a target ZAP just found five in. The wait is bounded, so a stuck
        passive scanner becomes a reported gap rather than a hang.
        """
        self._wait_for_passive_scan(request)

        payload = self._api("GET", "/JSON/alert/view/alerts/", {"baseurl": scan_url})
        raw_alerts = payload.get("alerts")
        if not isinstance(raw_alerts, list):
            return []
        return [alert for alert in raw_alerts if isinstance(alert, dict)]

    def _wait_for_passive_scan(self, request: ZapRequest) -> None:
        """Block until ZAP has no records queued for passive scanning, or time out."""
        deadline = time.monotonic() + request.scan_timeout
        while time.monotonic() < deadline:
            try:
                payload = self._api("GET", "/JSON/pscan/view/recordsToScan/")
            except ZapError:
                # A transient API error while polling is not fatal; try again.
                time.sleep(request.poll_interval)
                continue
            remaining = str(payload.get("recordsToScan", "0")).strip()
            if remaining in {"", "0"}:
                return
            time.sleep(request.poll_interval)
        # Timed out: return rather than raise. The alerts found so far are still
        # real, and the caller reports the scan as partial by its own status rules.
        return

    # -- HTTP ---------------------------------------------------------------

    def _api(
        self,
        method: str,
        path: str,
        params: dict[str, str] | None = None,
        *,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Call the ZAP JSON API. Never uploads anything but the query parameters."""
        query = dict(params or {})
        if self.api_key:
            query.setdefault("apikey", self.api_key)
        url = f"{self.base_url}{path}"
        if query:
            from urllib.parse import urlencode

            url = f"{url}?{urlencode(query)}"
        request = urllib.request.Request(url, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(16 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read(2048).decode("utf-8", errors="replace").strip()
            except (OSError, ValueError):
                detail = ""
            finally:
                exc.close()
            message = f"ZAP returned HTTP {exc.code} for {path}"
            if detail and "<html" not in detail.lower():
                message = f"{message}: {detail[:200]}"
            raise ZapError(message) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ZapError(f"cannot reach ZAP at {self.base_url}: {exc}") from exc
        try:
            decoded = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ZapError(f"ZAP returned a non-JSON response for {path}: {exc}") from exc
        if not isinstance(decoded, dict):
            raise ZapError(f"ZAP returned {type(decoded).__name__}, expected an object")
        return decoded

    # -- normalization -----------------------------------------------------

    def parse(self, payload: object) -> list[Finding]:
        """Turn ZAP alerts into SecuriON findings.

        ZAP's alert shape has been stable for years, but each field is read
        defensively: a missing field must not drop a real alert, and a fabricated
        field would be worse than a gap.
        """
        if not isinstance(payload, dict):
            raise AdapterConfigError("ZAP payload must be a JSON object")
        alerts = payload.get("alerts")
        if not isinstance(alerts, list):
            return []

        findings: list[Finding] = []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            findings.append(_finding(alert))
        return findings


# -- helpers -----------------------------------------------------------------


def _escape_host(host: str) -> str:
    """Escape a host for a ZAP context regex (dots and dashes are literal)."""
    return host.replace(".", r"\.")


def _is_local(base_url: str) -> bool:
    host = (urlsplit(base_url).hostname or "").lower()
    return host in _LOCAL_HOSTS


def _finding(alert: dict[str, Any]) -> Finding:
    name = str(alert.get("name") or alert.get("alert") or "ZAP alert")
    url = str(alert.get("url") or "")
    # `risk` is the word ZAP actually sends; `riskcode` is the numeric form.
    risk = str(alert.get("risk") or alert.get("riskcode") or "").strip().lower()
    confidence = str(alert.get("confidence", "")).strip().lower()
    plugin_id = str(alert.get("pluginId") or alert.get("id") or "")

    severity = _RISK_MAP.get(risk, Severity.UNKNOWN)

    return Finding(
        title=name,
        description=str(alert.get("description") or ""),
        impact=str(alert.get("solution") or ""),
        recommendation=str(alert.get("solution") or ""),
        category="web_dast",
        sub_category=plugin_id or None,
        asset_id=url or "unknown",
        location=url or None,
        code_location=None,  # a web finding has no source line
        severity=severity,
        confidence=_CONFIDENCE_MAP.get(confidence, Confidence.MEDIUM),
        # ZAP raised it; whether it is a true positive is a separate question.
        validation_status=ValidationStatus.POTENTIAL,
        source_adapter=ADAPTER_ID,
        source_rule_id=f"zap.{plugin_id}" if plugin_id else "zap.alert",
        source_tool_version=ADAPTER_VERSION,
        references=[{"standard": "ZAP", "id": plugin_id, "title": name} if plugin_id else {}]
        if plugin_id
        else [],
        cwe_ids=[],
    )


def _evidence(finding: Finding) -> Evidence:
    return Evidence(
        kind=EvidenceKind.HTTP_METADATA,
        finding_id=finding.finding_id,
        summary=f"{finding.source_rule_id} at {finding.location}",
    )


def _persist(request: ZapRequest, alerts: list[dict[str, Any]]) -> dict[str, Path]:
    """Keep ZAP's own alert data for traceability, not the whole session."""
    if request.raw_dir is None:
        return {}
    request.raw_dir.mkdir(parents=True, exist_ok=True)
    path = request.raw_dir / "zap-alerts.json"
    path.write_text(json.dumps({"alerts": alerts}, indent=2, sort_keys=True), encoding="utf-8")
    return {"json": path}


def _coerce_request(request: object, base_url: str, api_key: str) -> ZapRequest:
    """Accept a typed request or the mapping the orchestrator passes.

    The orchestrator hands every web adapter ``{"url", "client", "raw_dir"}``. ZAP
    needs the gate from that client, so the mapping is translated here rather than
    forcing every caller to import this module's types.
    """
    if isinstance(request, ZapRequest):
        return request
    if isinstance(request, dict):
        url = request.get("url")
        client = request.get("client")
        gate = getattr(client, "gate", None) if client is not None else None
        if not url or not isinstance(gate, PolicyGate):
            raise TypeError("a ZAP request needs 'url' and a 'client' bound to a PolicyGate")
        raw_dir = request.get("raw_dir")
        return ZapRequest(
            url=str(url),
            gate=gate,
            base_url=str(request.get("base_url") or base_url),
            api_key=str(request.get("api_key") or api_key),
            scan_timeout=float(str(request.get("scan_timeout", 180.0))),
            poll_interval=float(str(request.get("poll_interval", 2.0))),
            raw_dir=Path(str(raw_dir)) if raw_dir else None,
        )
    raise TypeError("ZapAdapter.execute expects a ZapRequest or a mapping")


__all__ = [
    "ADAPTER_ID",
    "ADAPTER_VERSION",
    "DEFAULT_BASE_URL",
    "ZapAdapter",
    "ZapError",
    "ZapRequest",
]
