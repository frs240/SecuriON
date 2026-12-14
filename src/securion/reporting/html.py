"""HTML report renderer (CLI_AND_DATA_CONTRACTS.md sections 5-6).

Self-contained: no remote scripts, styles or fonts. Every value that can carry
scanner or target data is escaped, because scanner output is untrusted input.
"""

from __future__ import annotations

from html import escape
from typing import Any

from securion.models import DISCLAIMER, Evidence, Finding, Scan, ToolRun
from securion.reporting.json import REPORT_SCHEMA_VERSION, build_report

_SEVERITY_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "informational": "sev-info",
    "unknown": "sev-unknown",
}

_STYLE = """
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
       margin: 0; padding: 2rem; line-height: 1.5; background: #ffffff; color: #16181d; }
h1 { font-size: 1.5rem; margin: 0 0 0.25rem; }
h2 { font-size: 1.1rem; margin: 2rem 0 0.5rem; border-bottom: 1px solid #d6d9e0; padding-bottom: 0.25rem; }
small { color: #5c626e; }
table { border-collapse: collapse; width: 100%; margin: 0.5rem 0; }
th, td { text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #e6e8ed; vertical-align: top; }
th { background: #f5f6f8; font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.9em;
       background: #f2f3f6; padding: 0.05rem 0.3rem; border-radius: 3px; }
.finding { border: 1px solid #e0e2e8; border-left-width: 4px; border-radius: 6px;
           padding: 0.9rem 1.1rem; margin: 0.8rem 0; }
.sev-critical { border-left-color: #7a0016; }
.sev-high { border-left-color: #b3261e; }
.sev-medium { border-left-color: #a05a00; }
.sev-low { border-left-color: #1a6b3c; }
.sev-info { border-left-color: #1f5f8b; }
.sev-unknown { border-left-color: #6b7280; }
.sev-critical .badge { background: #7a0016; }
.sev-high .badge { background: #b3261e; }
.sev-medium .badge { background: #a05a00; }
.sev-low .badge { background: #1a6b3c; }
.sev-info .badge { background: #1f5f8b; }
.sev-unknown .badge { background: #6b7280; }
.badge { color: #fff; border-radius: 4px; padding: 0.1rem 0.45rem; font-size: 0.78rem;
         font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
.meta { color: #5c626e; font-size: 0.85rem; margin: 0.3rem 0; }
.snippet { white-space: pre-wrap; background: #f7f8fa; border: 1px solid #e6e8ed;
           border-radius: 4px; padding: 0.6rem 0.8rem; margin: 0.5rem 0; overflow-x: auto; }
.notice { background: #fff8e1; border: 1px solid #f0d98a; border-radius: 6px;
          padding: 0.7rem 0.9rem; margin: 1rem 0; }
.limitations li { margin: 0.15rem 0; }
@media (prefers-color-scheme: dark) {
  body { background: #16181d; color: #e7e9ee; }
  th { background: #22252c; }
  th, td { border-bottom-color: #2c3038; }
  code { background: #22252c; }
  .snippet { background: #1c1f26; border-color: #2c3038; }
  .finding { border-color: #2c3038; }
  .notice { background: #2a2413; border-color: #5a4a15; }
  small, .meta { color: #9aa1ae; }
  h2 { border-bottom-color: #2c3038; }
  a { color: #7db3e8; }
}
"""


def _esc(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)


def _severity_badge(severity: str) -> str:
    """The colour comes from the parent `.finding` severity class, so the badge
    only needs the label."""
    return f'<span class="badge">{_esc(severity)}</span>'


def _location_block(finding: Finding) -> str:
    """Render the source location, stating plainly when line data is absent.

    Line and column numbers are never guessed: if the engine did not supply a
    line, the report says so rather than implying a location it does not have.
    """
    loc = finding.code_location
    if loc is None:
        # No source location. Name the asset the finding belongs to, then say
        # plainly that no location was reported rather than implying one.
        asset = f"Asset: <code>{_esc(finding.location or finding.asset_id)}</code> &middot; "
        return (
            f'<p class="meta">{asset}<strong>Location unavailable</strong> '
            "(engine did not report a source location)</p>"
        )

    parts = [f"File: <code>{_esc(loc.file_path)}</code>"]
    if loc.start_line is None:
        parts.append("<strong>Location unavailable</strong> (no line reported by the engine)")
    else:
        line = str(loc.start_line)
        if loc.end_line is not None and loc.end_line != loc.start_line:
            line = f"{loc.start_line}-{loc.end_line}"
        parts.append(f"Line: <code>{_esc(line)}</code>")
        if loc.start_column is not None:
            parts.append(f"Column: <code>{_esc(loc.start_column)}</code>")
    if loc.symbol:
        parts.append(f"Function/location: <code>{_esc(loc.symbol)}</code>")
    return f'<p class="meta">{" &middot; ".join(parts)}</p>'


def _finding_block(finding: Finding) -> str:
    rows: list[str] = [
        f'<div class="finding {_SEVERITY_CLASS.get(finding.severity.value, "sev-unknown")}">',
        f"<p>{_severity_badge(finding.severity.value)} <strong>{_esc(finding.title)}</strong></p>",
        f'<p class="meta">Category: <code>{_esc(finding.category)}</code>'
        + (f" / <code>{_esc(finding.sub_category)}</code>" if finding.sub_category else "")
        + f" &middot; Confidence: {_esc(finding.confidence.value)}"
        f" &middot; Validation: {_esc(finding.validation_status.value)}"
        f" &middot; Execution: {_esc(finding.execution_status.value)}</p>",
        f'<p class="meta">Source: <code>{_esc(finding.source_adapter)}</code>'
        + (f" rule <code>{_esc(finding.source_rule_id)}</code>" if finding.source_rule_id else "")
        + (
            f" version <code>{_esc(finding.source_tool_version)}</code>"
            if finding.source_tool_version
            else ""
        )
        + "</p>",
        _location_block(finding),
    ]
    if finding.description:
        rows.append(f"<p>{_esc(finding.description)}</p>")
    if finding.impact:
        rows.append(f"<p><strong>Impact:</strong> {_esc(finding.impact)}</p>")
    if finding.recommendation:
        rows.append(f"<p><strong>Recommendation:</strong> {_esc(finding.recommendation)}</p>")
    if finding.cwe_ids:
        rows.append('<p class="meta">CWE: ' + ", ".join(_esc(c) for c in finding.cwe_ids) + "</p>")
    if finding.false_positive_reason:
        rows.append(f'<p class="meta">Reviewer note: {_esc(finding.false_positive_reason)}</p>')
    rows.append("</div>")
    return "\n".join(rows)


def _summary_table(summary: dict[str, Any]) -> str:
    severity = summary["by_severity"]
    rows = ["<table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>"]
    for name in ("critical", "high", "medium", "low", "informational", "unknown"):
        rows.append(f"<tr><td>{_esc(name)}</td><td>{_esc(severity.get(name, 0))}</td></tr>")
    rows.append(
        f"<tr><td><strong>Total</strong></td><td><strong>{_esc(summary['total'])}</strong></td></tr>"
    )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def _tests_table(tests: dict[str, Any]) -> str:
    rows = ["<table><thead><tr><th>State</th><th>Count</th></tr></thead><tbody>"]
    for name in ("executed", "not_run", "unsupported", "errored", "inconclusive"):
        label = name.replace("_", " ")
        rows.append(f"<tr><td>{_esc(label)}</td><td>{_esc(tests.get(name, 0))}</td></tr>")
    rows.append("</tbody></table>")
    return "\n".join(rows)


def _coverage_block(coverage: dict[str, Any]) -> str:
    """Per-check coverage, rendered from the same document the JSON report uses.

    A check that did not run is shown with its status and reason, never folded into a
    count that reads as success. The summary line states the scan is incomplete when
    any check is, so the page cannot imply full coverage it does not have.
    """
    checks = coverage.get("checks") or []
    summary = coverage.get("summary") or {}
    if not checks:
        return (
            "<p><strong>No checks were recorded.</strong> Nothing was assessed; this is "
            "not a clean result.</p>"
        )

    rows = [
        "<table><thead><tr><th>Check</th><th>Category</th><th>Status</th>"
        "<th>Engine</th><th>Findings</th><th>Reason if not run</th></tr></thead><tbody>"
    ]
    for check in checks:
        rows.append(
            "<tr>"
            f"<td><code>{_esc(check['check_id'])}</code></td>"
            f"<td>{_esc(check['category'])}</td>"
            f"<td>{_esc(check['status'])}</td>"
            f"<td>{_esc(check['engine'])}</td>"
            f"<td>{_esc(check['findings'])}</td>"
            f"<td>{_esc(check['reason'] or '-')}</td>"
            "</tr>"
        )
    rows.append("</tbody></table>")

    if summary.get("complete"):
        headline = (
            f"<p>{_esc(summary.get('checks', len(checks)))} check(s); every selected "
            "check finished.</p>"
        )
    else:
        incomplete = ", ".join(summary.get("incomplete_checks") or [])
        headline = (
            '<p class="notice"><strong>This scan is incomplete.</strong> '
            f"These checks did not finish: {_esc(incomplete)}. A category with an "
            "unfinished check is not a passing category.</p>"
        )
    return headline + "\n".join(rows)


def _correlation_block(groups: list[dict[str, Any]]) -> str:
    """Issues more than one engine reported.

    Rendered only when there is something to say. The severity shown is the most severe
    single engine assessment, and the wording says so, because a reader who sees
    "reported by 2 engines" may otherwise assume the tools agreed on the risk.
    """
    if not groups:
        return ""
    rows = [
        "<table><thead><tr><th>Location</th><th>Category</th><th>Engines</th>"
        "<th>Severity</th><th>Rule ids</th></tr></thead><tbody>"
    ]
    for group in groups:
        rows.append(
            "<tr>"
            f"<td><code>{_esc(group['location'])}</code></td>"
            f"<td>{_esc(group['category'])}</td>"
            f"<td>{_esc(', '.join(group['engines']))}</td>"
            f"<td>{_esc(group['severity'])}</td>"
            f"<td>{_esc(', '.join(group['rule_ids']) or '-')}</td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return (
        "<h2>Correlated findings</h2>"
        "<p>These issues were reported independently by more than one engine. Each "
        "engine's own finding is kept in the list above with its own evidence and rule "
        "id. The severity shown is the most severe single assessment; it is not raised "
        "because several tools agreed.</p>\n" + "\n".join(rows)
    )


def _tool_runs_table(tool_runs: list[ToolRun]) -> str:
    if not tool_runs:
        return "<p>The following engine runs were recorded: none.</p>"
    rows = [
        "<table><thead><tr><th>Adapter</th><th>Tool</th><th>Version</th>"
        "<th>Status</th><th>Error</th></tr></thead><tbody>"
    ]
    for run in tool_runs:
        rows.append(
            "<tr>"
            f"<td><code>{_esc(run.adapter_id)}</code></td>"
            f"<td>{_esc(run.tool_name)}</td>"
            f"<td>{_esc(run.tool_version or 'unknown')}</td>"
            f"<td>{_esc(run.status.value)}</td>"
            f"<td>{_esc(run.error_summary or run.error_code or '')}</td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def render_html(
    scan: Scan,
    findings: list[Finding],
    evidence: list[Evidence],
    tool_runs: list[ToolRun],
) -> str:
    """Self-contained HTML report built from persisted results."""
    report = build_report(scan, findings, evidence, tool_runs)
    meta = report["scan"]

    limitations = "".join(f"<li>{_esc(item)}</li>" for item in meta["limitations"])
    limitations_block = (
        f'<ul class="limitations">{limitations}</ul>'
        if limitations
        else "<p>No limitations recorded for this scan.</p>"
    )

    finding_blocks = "\n".join(_finding_block(f) for f in findings)
    if not findings:
        finding_blocks = (
            "<p><strong>No findings</strong> detected by the checks executed in this scan. "
            "This does not prove the target is secure.</p>"
        )

    evidence_blocks = (
        "<table><thead><tr><th>Kind</th><th>Summary</th><th>Artifact</th></tr></thead><tbody>"
        + "".join(
            "<tr>"
            f"<td>{_esc(item['kind'])}</td>"
            f"<td>{_esc(item['summary'])}</td>"
            f"<td>{_esc(item['artifact_path'] or '-')}</td>"
            "</tr>"
            for item in report["evidence"]
        )
        + "</tbody></table>"
        if report["evidence"]
        else "<p>No exportable evidence recorded.</p>"
    )

    coverage_block = _coverage_block(report["coverage"])
    correlation_block = _correlation_block(report.get("correlations") or [])

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecuriON report {_esc(scan.scan_id)}</title>
<style>{_STYLE}</style>
</head>
<body>
<h1>SecuriON security assessment report</h1>
<p class="meta">Schema <code>{_esc(REPORT_SCHEMA_VERSION)}</code> &middot;
Scan <code>{_esc(scan.scan_id)}</code> &middot;
Generated {_esc(meta["finished_at"] or meta["created_at"])}</p>

<div class="notice"><strong>Scope of these results.</strong> {_esc(DISCLAIMER)}</div>

<h2>Executive summary</h2>
<p>{_esc(meta["target_display"])} &mdash; profile <code>{_esc(meta["profile"])}</code>,
target type <code>{_esc(meta["target_type"])}</code>, status <code>{_esc(meta["status"])}</code>.</p>
{_summary_table(report["summary"])}

<h2>Scan configuration</h2>
<table><tbody>
<tr><th>Scan ID</th><td><code>{_esc(scan.scan_id)}</code></td></tr>
<tr><th>Created</th><td>{_esc(meta["created_at"])}</td></tr>
<tr><th>Started</th><td>{_esc(meta["started_at"] or "not started")}</td></tr>
<tr><th>Finished</th><td>{_esc(meta["finished_at"] or "not finished")}</td></tr>
<tr><th>Target</th><td>{_esc(meta["target_display"])}</td></tr>
<tr><th>Target type</th><td>{_esc(meta["target_type"])}</td></tr>
<tr><th>Profile</th><td>{_esc(meta["profile"])}</td></tr>
<tr><th>Scope reference</th><td>{_esc(meta["scope_id"] or "none recorded")}</td></tr>
</tbody></table>

<h2>Engine runs</h2>
{_tool_runs_table(tool_runs)}

<h2>Test execution</h2>
{_tests_table(meta["tests"])}

<h2>Coverage</h2>
{coverage_block}

{correlation_block}
<h2>Findings</h2>
{finding_blocks}

<h2>Evidence</h2>
{evidence_blocks}

<h2>Limitations</h2>
{limitations_block}
</body>
</html>
"""
