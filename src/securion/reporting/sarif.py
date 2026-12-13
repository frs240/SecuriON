"""SARIF 2.1.0 export (IMPLEMENTATION_PLAN Phase 6, CLI_AND_DATA_CONTRACTS section 6).

SARIF is what CI systems and GitHub code scanning consume, so the fields a consumer
relies on are the ones this module is careful about:

- ``ruleId`` is the engine's own rule id, unmodified, so a result can be traced back
  to the rule that fired. It is never renumbered.
- ``level`` maps from SecuriON severity, and ``unknown`` maps to ``none`` rather than
  being promoted to ``warning``.
- A physical location carries a **relative POSIX path** and one-based line/column.
  When the engine did not report a line, no ``region`` is emitted — a fabricated line
  would point a reviewer at the wrong code.
- Results are sorted, so exporting the same scan twice produces byte-identical output
  and a CI diff shows only real changes.
"""

from __future__ import annotations

import json
from typing import Any

from securion import __version__
from securion.models import Evidence, Finding, Scan, Severity

SARIF_VERSION = "2.1.0"
_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)

TOOL_NAME = "SecuriON"

#: SecuriON severity -> SARIF result level. `unknown` is deliberately `none`: the
#: engine made no severity claim, and SARIF's `warning` would invent one.
_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "note",
    Severity.UNKNOWN: "none",
}


def render_sarif(scan: Scan, findings: list[Finding], evidence: list[Evidence]) -> str:
    """Serialize a scan to a SARIF 2.1.0 document.

    ``evidence`` is accepted for signature parity with the other renderers; SARIF
    carries evidence as text inside the result, not as separate records.
    """
    ordered = sorted(findings, key=_sort_key)
    document = {
        "$schema": _SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": _driver(ordered)},
                "results": [_result(finding) for finding in ordered],
                "invocations": [_invocation(scan)],
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _sort_key(finding: Finding) -> tuple[str, str, int, int, str]:
    loc = finding.code_location
    return (
        loc.file_path if loc else "",
        finding.source_rule_id or "",
        loc.start_line if loc and loc.start_line else 0,
        loc.start_column if loc and loc.start_column else 0,
        finding.title,
    )


def _driver(findings: list[Finding]) -> dict[str, Any]:
    """The tool block, with one rule descriptor per distinct rule id."""
    rules: dict[str, dict[str, Any]] = {}
    for finding in findings:
        rule_id = finding.source_rule_id or "securion.finding"
        if rule_id in rules:
            continue
        rules[rule_id] = {
            "id": rule_id,
            "name": _rule_name(rule_id),
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.description or finding.title},
            "help": {"text": finding.recommendation or ""},
            "defaultConfiguration": {
                "level": _LEVEL_MAP.get(finding.severity, "none"),
            },
            "properties": {
                "category": finding.category,
                "source_adapter": finding.source_adapter,
                "confidence": finding.confidence.value,
                "validation_status": finding.validation_status.value,
                **({"cwe": finding.cwe_ids} if finding.cwe_ids else {}),
            },
        }

    driver: dict[str, Any] = {
        "name": TOOL_NAME,
        "version": __version__,
        "informationUri": "https://github.com/example/securion",
    }
    if rules:
        driver["rules"] = [rules[key] for key in sorted(rules)]
    return driver


def _rule_name(rule_id: str) -> str:
    """A short, stable name for a rule id, as SARIF's `name` expects."""
    return rule_id.rsplit(".", 1)[-1] or rule_id


def _invocation(scan: Scan) -> dict[str, Any]:
    invocation: dict[str, Any] = {
        "executionSuccessful": scan.status.value in {"completed", "partial"},
        "properties": {
            "scan_id": scan.scan_id,
            "target_type": scan.target_type.value,
            "target": scan.target_display,
            "profile": scan.profile,
            "status": scan.status.value,
        },
    }
    if scan.started_at is not None:
        invocation["startTimeUtc"] = scan.started_at.isoformat()
    if scan.finished_at is not None:
        invocation["endTimeUtc"] = scan.finished_at.isoformat()
    return invocation


def _result(finding: Finding) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": finding.source_rule_id or "securion.finding",
        "level": _LEVEL_MAP.get(finding.severity, "none"),
        "message": {"text": finding.title},
        "properties": {
            "source_adapter": finding.source_adapter,
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "validation_status": finding.validation_status.value,
            "execution_status": finding.execution_status.value,
            "asset_id": finding.asset_id,
            "fingerprint": finding.fingerprint,
        },
    }
    if finding.source_tool_version:
        result["properties"]["source_tool_version"] = finding.source_tool_version
    if finding.recommendation:
        result["fixes"] = []  # a recommendation is not an automated fix
        result["message"]["markdown"] = (
            f"{finding.title}\n\n{finding.description}\n\n**Remediation:** {finding.recommendation}"
        )

    locations = _locations(finding)
    if locations:
        result["locations"] = locations
    else:
        # A finding with no file (a dependency, a header) still belongs in the
        # report; it simply has nowhere to point.
        result["locations"] = []
    return result


def _locations(finding: Finding) -> list[dict[str, Any]]:
    loc = finding.code_location
    if loc is None:
        return []

    physical: dict[str, Any] = {
        "artifactLocation": {
            "uri": loc.file_path,
            # A relative path is required: an absolute one would leak the machine's
            # layout and would not resolve in the CI checkout.
            "uriBaseId": "%SRCROOT%",
        }
    }
    # Only emit a region when the engine reported a line. Inventing one would point a
    # reviewer at code that is not the finding.
    if loc.start_line is not None:
        region: dict[str, Any] = {"startLine": loc.start_line}
        if loc.end_line is not None and loc.end_line != loc.start_line:
            region["endLine"] = loc.end_line
        if loc.start_column is not None:
            region["startColumn"] = loc.start_column
        if loc.end_column is not None and loc.end_column != loc.start_column:
            region["endColumn"] = loc.end_column
        physical["region"] = region

    location: dict[str, Any] = {"physicalLocation": physical}
    if loc.symbol:
        location["logicalLocations"] = [
            {"name": loc.symbol, "fullyQualifiedName": loc.symbol, "kind": "function"}
        ]
    return [location]


__all__ = ["SARIF_VERSION", "TOOL_NAME", "render_sarif"]
