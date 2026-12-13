"""JSON report renderer (CLI_AND_DATA_CONTRACTS.md sections 5-6).

The report is rendered from persisted results only. Exporting never launches a
second scan and never alters findings.
"""

from __future__ import annotations

import json
from typing import Any

from securion.analysis.correlate import correlate
from securion.models import DISCLAIMER, Evidence, Finding, Scan, ToolRun
from securion.reporting.coverage import build_coverage, summarise

REPORT_SCHEMA_VERSION = "1.0.0"


def _finding_payload(finding: Finding) -> dict[str, Any]:
    loc = finding.code_location
    return {
        "finding_id": finding.finding_id,
        "fingerprint": finding.fingerprint,
        "title": finding.title,
        "description": finding.description,
        "impact": finding.impact,
        "recommendation": finding.recommendation,
        "category": finding.category,
        "sub_category": finding.sub_category,
        "asset_id": finding.asset_id,
        "location": finding.location,
        "location_available": finding.location_available,
        "code_location": (
            {
                "file_path": loc.file_path,
                "start_line": loc.start_line,
                "end_line": loc.end_line,
                "start_column": loc.start_column,
                "end_column": loc.end_column,
                "symbol": loc.symbol,
            }
            if loc is not None
            else None
        ),
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "validation_status": finding.validation_status.value,
        "execution_status": finding.execution_status.value,
        "source_adapter": finding.source_adapter,
        "source_rule_id": finding.source_rule_id,
        "source_tool_version": finding.source_tool_version,
        "provenance": [record.to_dict() for record in finding.provenance],
        "references": finding.references,
        "evidence_ids": finding.evidence_ids,
        "cwe_ids": finding.cwe_ids,
        "cvss": finding.cvss,
        "first_seen": finding.first_seen.isoformat(),
        "last_seen": finding.last_seen.isoformat(),
        "false_positive_reason": finding.false_positive_reason,
    }


def _tool_run_payload(run: ToolRun) -> dict[str, Any]:
    return {
        "adapter_id": run.adapter_id,
        "tool_name": run.tool_name,
        "tool_version": run.tool_version,
        "status": run.status.value,
        "exit_code": run.exit_code,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "command_metadata": run.command_metadata,
        "stdout_artifact": run.stdout_artifact,
        "stderr_artifact": run.stderr_artifact,
        "error_code": run.error_code,
        "error_summary": run.error_summary,
    }


def build_report(
    scan: Scan,
    findings: list[Finding],
    evidence: list[Evidence],
    tool_runs: list[ToolRun],
) -> dict[str, Any]:
    """Assemble the report document from persisted records."""
    summary = scan.summarize(findings, tool_runs)
    exportable_evidence = [e for e in evidence if e.exportable]
    coverage_rows = build_coverage(tool_runs, findings)
    correlation_groups = correlate(findings)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "scan": {
            "scan_id": scan.scan_id,
            "created_at": scan.created_at.isoformat(),
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "target_type": scan.target_type.value,
            "target_display": scan.target_display,
            "scope_id": scan.scope_id,
            "profile": scan.profile,
            "status": scan.status.value,
            "tool_versions": scan.tool_versions,
            "ruleset_versions": scan.ruleset_versions,
            "environment": scan.environment,
            "limitations": scan.limitations,
            "audit_log": scan.audit_log,
            "tests": {
                "executed": summary.tests_executed,
                "not_run": summary.tests_not_run,
                "unsupported": summary.tests_unsupported,
                "errored": summary.tests_errored,
                "inconclusive": summary.tests_inconclusive,
            },
        },
        "summary": {
            "total": summary.total,
            "by_severity": summary.by_severity,
            "by_validation": summary.by_validation,
        },
        "coverage": {
            "checks": [row.to_dict() for row in coverage_rows],
            "summary": summarise(coverage_rows),
        },
        "correlations": [group.to_dict() for group in correlation_groups],
        "findings": [_finding_payload(f) for f in sorted(findings, key=lambda f: f.fingerprint)],
        "evidence": [
            {
                "evidence_id": e.evidence_id,
                "finding_id": e.finding_id,
                "kind": e.kind.value,
                "summary": e.summary,
                "artifact_path": e.artifact_path,
                "sha256": e.sha256,
                "redactions": e.redactions,
                "collected_at": e.collected_at.isoformat(),
                "sensitive": e.sensitive,
            }
            for e in exportable_evidence
        ],
        "tool_runs": [_tool_run_payload(r) for r in tool_runs],
        "disclaimer": DISCLAIMER,
    }


def render_json(
    scan: Scan,
    findings: list[Finding],
    evidence: list[Evidence],
    tool_runs: list[ToolRun],
) -> str:
    """Deterministic, machine-readable report."""
    document = build_report(scan, findings, evidence, tool_runs)
    return json.dumps(document, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
