"""Web passive assessment adapter.

Fetches a URL through the scope-limited client and runs the passive checks against
the response. It sends only GET requests and mutates nothing, which is what makes it
safe under the `passive` profile.

The adapter never receives a raw HTTP client: it is constructed with an
:class:`HttpClient`, which is already bound to a :class:`PolicyGate`. That is the
structural guarantee that a web check cannot reach an unauthorized host.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.models import (
    CodeLocation,  # noqa: F401 - re-exported for typing clarity
    Evidence,
    EvidenceKind,
    Finding,
    ToolRunStatus,
)
from securion.net.checks import CheckOutcome, executed_check_ids, run_passive_checks
from securion.net.http_client import HttpClient, HttpError, PolicyViolation

ADAPTER_ID = "securion-web-passive"
ADAPTER_VERSION = "1.0.0"


@dataclass
class WebRequest:
    """One URL to assess. The client decides whether that is allowed."""

    url: str
    client: HttpClient
    raw_dir: Path | None = None
    follow_paths: tuple[str, ...] = field(default_factory=tuple)


class WebPassiveAdapter(Adapter):
    """Passive HTTP security checks against a single URL."""

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="SecuriON passive HTTP checks",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.WEB_PASSIVE}),
            target_types=frozenset({"web", "api"}),
            requires_network=True,
            active=False,
            executable_names=(),
            execution_timeout_seconds=120.0,
            notes=(
                "Reads response headers and cookies only. Sends GET requests and "
                "changes no server state. Every request is authorized by the scope gate."
            ),
        )

    def check_availability(self) -> Availability:
        return Availability.available(found_at="built-in", version=ADAPTER_VERSION)

    def ruleset_version(self) -> str:
        return f"builtin:{ADAPTER_VERSION}"

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        if not config.get("url"):
            problems.append("a URL is required")
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request)

        try:
            response = request.client.get(request.url)
        except PolicyViolation as exc:
            # A refusal is an authorization outcome, not an engine failure: the
            # check did not run, so it must be NOT_RUN with the reason preserved.
            result = AdapterResult.not_run(f"request refused by scope policy: {exc}")
            return result
        except HttpError as exc:
            return AdapterResult.error("WEB_REQUEST_FAILED", f"request failed: {exc}")

        secure = response.url.lower().startswith("https://")
        findings = run_passive_checks(response, secure=secure)
        evidence = [_evidence_for(finding, response.url) for finding in findings]

        raw_artifacts = _persist_summary(request, response.url, response.status, findings)

        executed = executed_check_ids(response, secure=secure)
        return AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=findings_to_findings(findings, response.url),
            evidence=evidence,
            raw_artifacts=raw_artifacts,
            message=(f"{len(findings)} finding(s) from {len(executed)} check(s) on {response.url}"),
            command=["<builtin:securion.web-passive>", "GET", response.url],
        )

    def parse(self, payload: object) -> list[Finding]:
        if isinstance(payload, dict) and "findings" in payload:
            return list(payload["findings"])
        raise TypeError("WebPassiveAdapter.parse expects a result mapping; it produces findings")


def _coerce_request(request: object) -> WebRequest:
    if isinstance(request, WebRequest):
        return request
    if isinstance(request, dict):
        client = request.get("client")
        url = request.get("url")
        if not isinstance(client, HttpClient) or not url:
            raise TypeError("a web request needs both 'client' and 'url'")
        return WebRequest(
            url=str(url),
            client=client,
            raw_dir=Path(str(request["raw_dir"])) if request.get("raw_dir") else None,
            follow_paths=tuple(str(p) for p in request.get("follow_paths", ())),
        )
    raise TypeError("WebPassiveAdapter.execute expects a WebRequest or a mapping")


def _evidence_for(outcome: CheckOutcome, url: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.HTTP_METADATA,
        summary=f"{outcome.check_id} at {url}: {outcome.evidence_summary}",
        sensitive=False,
    )


def _persist_summary(
    request: WebRequest, url: str, status: int, findings: list[CheckOutcome]
) -> dict[str, Path]:
    """Record which checks ran and what they found, not the raw response body.

    Storing a full response is avoided deliberately: it may contain tokens, personal
    data or a session cookie. The summary is enough to reproduce the reasoning.
    """
    if request.raw_dir is None:
        return {}
    request.raw_dir.mkdir(parents=True, exist_ok=True)
    import json

    path = request.raw_dir / "web-passive.json"
    path.write_text(
        json.dumps(
            {
                "url": url,
                "status": status,
                "findings": [
                    {
                        "check_id": f.check_id,
                        "severity": f.severity.value,
                        "detail": f.detail,
                        "evidence": f.evidence_summary,
                    }
                    for f in findings
                ],
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return {"json": path}


def findings_to_findings(outcomes: list[CheckOutcome], url: str) -> list[Finding]:
    """Convert check outcomes into the common finding model."""
    converted: list[Finding] = []
    for outcome in outcomes:
        converted.append(
            Finding(
                title=outcome.title,
                description=outcome.detail,
                impact=outcome.detail,
                recommendation=outcome.recommendation,
                category=outcome.category,
                sub_category=outcome.check_id,
                asset_id=url,
                location=url,
                code_location=None,  # a header finding has no source line
                severity=outcome.severity,
                confidence=outcome.confidence,
                validation_status=outcome.validation_status,
                source_adapter=ADAPTER_ID,
                source_rule_id=outcome.check_id,
                source_tool_version=ADAPTER_VERSION,
                evidence_ids=[],
            )
        )
    return converted
