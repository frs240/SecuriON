"""Report services: load persisted results, render to terminal, export files.

Terminal output and exported reports are rendered from the *same* persisted
result. Exporting a report never launches a second scan
(CLI_AND_DATA_CONTRACTS.md section 6).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from securion.models import DISCLAIMER, Evidence, Finding, Scan, ToolRun
from securion.reporting.html import render_html
from securion.reporting.json import build_report, render_json
from securion.reporting.pdf import render_pdf
from securion.reporting.sarif import render_sarif
from securion.storage.database import Database
from securion.storage.repository import ScanRepository
from securion.terminal import severity_style, status_text, table_box

EXPORT_FORMATS = ("html", "json", "sarif", "pdf")


@dataclass(frozen=True)
class ScanResult:
    """Everything persisted for one scan, ready to render."""

    scan: Scan
    findings: list[Finding]
    evidence: list[Evidence]
    tool_runs: list[ToolRun]
    report_dir: Path

    def export(self, format: str) -> tuple[str, str | bytes]:
        """Return ``(filename, content)`` for the requested format.

        Text formats return ``str``; PDF returns ``bytes``, because it is a binary
        container and decoding it through UTF-8 would corrupt it.
        """
        if format == "json":
            return "report.json", render_json(
                self.scan, self.findings, self.evidence, self.tool_runs
            )
        if format == "html":
            return "index.html", render_html(
                self.scan, self.findings, self.evidence, self.tool_runs
            )
        if format == "sarif":
            return "report.sarif", render_sarif(self.scan, self.findings, self.evidence)
        if format == "pdf":
            return "report.pdf", render_pdf(self.scan, self.findings, self.evidence, self.tool_runs)
        raise ValueError(
            f"unsupported format {format!r}; choose one of: {', '.join(EXPORT_FORMATS)}"
        )


def open_database(data_dir: Path) -> Database:
    db = Database(data_dir / "securion.db")
    db.migrate()
    return db


def render_json_document(result: ScanResult) -> str:
    """The JSON report document as text, for `--format json` output."""
    return render_json(result.scan, result.findings, result.evidence, result.tool_runs)


def report_document(result: ScanResult) -> dict:
    return build_report(result.scan, result.findings, result.evidence, result.tool_runs)


def list_scans(data_dir: Path, limit: int = 50) -> list[Scan]:
    db = open_database(data_dir)
    try:
        return ScanRepository(db).list_scans(limit=limit)
    finally:
        db.close()


def load(data_dir: Path, scan_id: str) -> ScanResult | None:
    db = open_database(data_dir)
    try:
        repo = ScanRepository(db)
        scan = repo.get_scan(scan_id)
        if scan is None:
            return None
        return ScanResult(
            scan=scan,
            findings=repo.get_findings(scan_id),
            evidence=repo.get_evidence(scan_id),
            tool_runs=repo.get_tool_runs(scan_id),
            report_dir=data_dir / "reports" / scan_id,
        )
    finally:
        db.close()


def export(result: ScanResult, format: str, out: Path | None = None) -> Path:
    """Write the report for a stored scan and return the file path."""
    filename, content = result.export(format)
    directory = (out or result.report_dir).expanduser().resolve()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def write_metadata(result: ScanResult) -> Path:
    """Record scan metadata alongside the report for traceability."""
    directory = result.report_dir
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "scan_id": result.scan.scan_id,
        "target_type": result.scan.target_type.value,
        "target_display": result.scan.target_display,
        "profile": result.scan.profile,
        "status": result.scan.status.value,
        "created_at": result.scan.created_at.isoformat(),
        "exported_at": datetime.now(UTC).isoformat(),
        "tool_versions": result.scan.tool_versions,
        "counts": {
            "findings": len(result.findings),
            "evidence": len(result.evidence),
            "tool_runs": len(result.tool_runs),
        },
    }
    path = directory / "metadata.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


def render_scan_table(console: Console, scans: list[Scan]) -> None:
    """Two lines per scan, each within 80 columns.

    Deliberately not a Rich table: on a narrow terminal a table truncates the
    scan ID, which is the exact value the user must copy into ``report show``.
    """
    if not scans:
        console.print("No scans recorded.")
        return
    for scan in scans:
        console.print(
            f"{scan.scan_id}  {scan.target_type.value:14}  {scan.profile:8}  {scan.status.value}"
        )
        console.print(
            f"    created {scan.created_at.isoformat(timespec='seconds')}  "
            f"target {scan.target_display}"
        )


def render_summary(console: Console, result: ScanResult) -> None:
    """Terminal summary built from persisted results, matching the report.

    Status and severity carry a readable word as well as a colour, so the output
    stays meaningful with colour disabled (TERMINAL_UI_DESIGN.md section 10).
    """
    scan = result.scan
    summary = scan.summarize(result.findings, result.tool_runs)

    head = Table(show_header=False, box=None)
    head.add_column("Field", style="bold", no_wrap=True)
    head.add_column("Value", overflow="fold")
    head.add_row("Scan ID", scan.scan_id)
    head.add_row("Target", scan.target_display)
    head.add_row("Target type", scan.target_type.value)
    head.add_row("Profile", scan.profile)
    head.add_row("Status", status_text(scan.status.value))
    head.add_row("Created", scan.created_at.isoformat(timespec="seconds"))
    head.add_row(
        "Finished",
        scan.finished_at.isoformat(timespec="seconds") if scan.finished_at else "not finished",
    )
    head.add_row("Scope", scan.scope_id or "none recorded")
    console.print(head)
    console.print()

    severity = Table(title="Findings by severity", box=table_box())
    severity.add_column("Severity")
    severity.add_column("Count", justify="right")
    for name, count in summary.by_severity.items():
        severity.add_row(Text(name, style=severity_style(name)), str(count))
    severity.add_row("[bold]Total[/bold]", f"[bold]{summary.total}[/bold]")
    console.print(severity)
    console.print()

    validation = Table(title="Findings by validation status", box=table_box())
    validation.add_column("Validation")
    validation.add_column("Count", justify="right")
    for name, count in summary.by_validation.items():
        validation.add_row(name, str(count))
    console.print(validation)
    console.print()

    tests = Table(title="Test execution", box=table_box())
    tests.add_column("State")
    tests.add_column("Count", justify="right")
    tests.add_row("executed", str(summary.tests_executed))
    tests.add_row(status_text("not_run"), str(summary.tests_not_run))
    tests.add_row(status_text("unsupported"), str(summary.tests_unsupported))
    tests.add_row(status_text("error"), str(summary.tests_errored))
    tests.add_row(status_text("inconclusive"), str(summary.tests_inconclusive))
    console.print(tests)
    if summary.tests_not_run or summary.tests_unsupported or summary.tests_errored:
        console.print("Checks that did not run are not passes; see Limitations.", style="dim")

    if result.tool_runs:
        console.print()
        runs = Table(title="Engine runs", box=table_box())
        runs.add_column("Adapter", no_wrap=True)
        runs.add_column("Tool")
        runs.add_column("Version")
        runs.add_column("Status", no_wrap=True)
        runs.add_column("Error", overflow="fold")
        for run in result.tool_runs:
            runs.add_row(
                run.adapter_id,
                run.tool_name,
                run.tool_version or "unknown",
                status_text(run.status.value),
                run.error_summary or run.error_code or "",
            )
        console.print(runs)

    if result.findings:
        console.print()
        # One block per finding rather than a narrow table: a table folds long
        # paths mid-value, and the location is exactly the part a reader needs in
        # order to copy it. Two lines keep it whole at any terminal width.
        console.print(f"Findings ({len(result.findings)})", style="bold")
        for index, finding in enumerate(result.findings, start=1):
            console.print(
                f"  {index:>2}.",
                Text(
                    finding.severity.value.upper(),
                    style=severity_style(finding.severity.value),
                ),
                finding.title,
            )
            console.print(
                f"      {_location_text(finding)}  "
                f"[{finding.validation_status.value}, {finding.confidence.value} confidence]",
                style="dim",
            )
            console.print(
                f"      rule {finding.source_rule_id} via {finding.source_adapter}",
                style="dim",
            )

    if scan.limitations:
        console.print()
        console.print("Limitations", style="bold")
        for item in scan.limitations:
            console.print(f"  - {item}")

    console.print()
    console.print(DISCLAIMER, style="dim")
    console.print(f"Reports: {result.report_dir}", style="dim")


def _location_text(finding: Finding) -> str:
    """File and line when the engine supplied them, otherwise say so."""
    loc = finding.code_location
    if loc is None:
        return finding.location or "Location unavailable"
    if loc.start_line is None:
        return f"{loc.file_path} (Location unavailable: no line reported)"
    line = str(loc.start_line)
    if loc.end_line is not None and loc.end_line != loc.start_line:
        line = f"{loc.start_line}-{loc.end_line}"
    suffix = f":{line}"
    if loc.start_column is not None:
        suffix += f":{loc.start_column}"
    if loc.symbol:
        suffix += f" ({loc.symbol})"
    return f"{loc.file_path}{suffix}"
