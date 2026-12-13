"""PDF report renderer (IMPLEMENTATION_PLAN Phase 6).

Rendered from the same `ScanResult` the HTML and JSON reports use, so the three agree
by construction rather than by discipline.

PDF needs `fpdf2` and its transitive dependencies, which is why it is an optional extra:
a user who only wants HTML should not carry a font stack. Without it, the command
reports `PdfUnavailable` and the CLI turns that into exit 3 — "install the extra" — never
a traceback or an empty file.

Text is written with `cell`/`multi_cell` from data, never as markup, so a finding title
containing `<script>` or a brace is a string like any other. Widths are computed from the
page, so a deeply nested path wraps instead of running off the page.
"""

from __future__ import annotations

from typing import Any

from securion.models import (
    DISCLAIMER,
    Evidence,
    Finding,
    Scan,
    ToolRun,
)
from securion.reporting.coverage import build_coverage, summarise

#: Points, the PDF unit. A4 is 595 x 842.
_PAGE_WIDTH = 210.0
_PAGE_HEIGHT = 297.0
_MARGIN = 15.0
_CONTENT_WIDTH = _PAGE_WIDTH - (2 * _MARGIN)

#: fpdf2 ignores a colour change until a drawing call follows it; these are the accents
#: for the section headings, kept close to the HTML report's palette.
_HEADING_COLOUR = (22, 24, 29)
_MUTED = (92, 98, 110)
_SEVERITY_COLOUR = {
    "critical": (122, 0, 22),
    "high": (179, 38, 30),
    "medium": (160, 90, 0),
    "low": (26, 107, 60),
    "informational": (31, 95, 139),
    "unknown": (107, 114, 128),
}


class PdfUnavailable(RuntimeError):
    """The optional PDF dependency is not installed."""


def _load_fpdf() -> Any | None:
    """Import `fpdf2`, or return None when the extra is not installed."""
    try:
        from fpdf import FPDF
    except ImportError:
        return None
    return FPDF


def pdf_available() -> bool:
    """Whether PDF export can run. Checked without importing the library."""
    return _load_fpdf() is not None


def render_pdf(
    scan: Scan,
    findings: list[Finding],
    evidence: list[Evidence],
    tool_runs: list[ToolRun],
) -> bytes:
    """Render the report to PDF bytes."""
    fpdf_class = _load_fpdf()
    if fpdf_class is None:
        raise PdfUnavailable(
            "PDF export needs the optional 'pdf' extra: python -m pip install \"securion-cli[pdf]\""
        )
    return _build(fpdf_class, scan, findings, evidence, tool_runs)


def build_pdf(
    scan: Scan,
    findings: list[Finding],
    evidence: list[Evidence],
    tool_runs: list[ToolRun],
) -> bytes:
    """Alias kept for callers that name the format rather than the action."""
    return render_pdf(scan, findings, evidence, tool_runs)


def _build(
    fpdf_class: Any,
    scan: Scan,
    findings: list[Finding],
    evidence: list[Evidence],
    tool_runs: list[ToolRun],
) -> bytes:
    pdf = fpdf_class(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=_MARGIN)
    pdf.set_title(f"SecuriON report {scan.scan_id}")
    pdf.set_creator("SecuriON")
    pdf.add_page()

    _heading(pdf, "SecuriON security assessment report", size=16)
    _muted(pdf, f"Scan {scan.scan_id} - {scan.created_at.isoformat(timespec='seconds')}")
    _muted(pdf, f"{scan.target_display} - profile {scan.profile}, {scan.target_type.value}")
    _muted(pdf, f"Status: {scan.status.value}")
    _body(pdf, DISCLAIMER, colour=_MUTED)
    pdf.ln(2)

    _section(pdf, "Engine runs")
    if tool_runs:
        for run in tool_runs:
            version = f" {run.tool_version}" if run.tool_version else ""
            _body(pdf, f"[{run.status.value.upper()}] {run.adapter_id}{version} - {run.tool_name}")
            if run.error_summary and run.status.value != "success":
                _muted(pdf, f"    {run.error_summary}")
    else:
        _body(pdf, "No engine runs were recorded.")

    _section(pdf, "Coverage")
    rows = build_coverage(tool_runs, findings)
    summary = summarise(rows)
    if not summary["complete"]:
        _body(
            pdf,
            "This scan is incomplete. These checks did not finish: "
            + ", ".join(summary["incomplete_checks"]),
            colour=_SEVERITY_COLOUR["high"],
        )
    for row in rows:
        _body(pdf, f"[{row.status}] {row.check_id} - {row.engine} - {row.findings} finding(s)")
        if row.reason:
            _muted(pdf, f"    {row.reason}")

    _section(pdf, f"Findings ({len(findings)})")
    if not findings:
        _body(pdf, "No findings were detected by the checks executed in this scan.")
    for finding in findings:
        _finding_block(pdf, finding)

    exportable = [record for record in evidence if record.exportable]
    _section(pdf, f"Evidence ({len(exportable)})")
    if not exportable:
        _body(pdf, "No exportable evidence was recorded.")
    for record in exportable:
        _body(pdf, f"[{record.kind.value}] {record.summary}")
        if record.artifact_path:
            _muted(pdf, f"    artifact: {record.artifact_path}")

    _section(pdf, "Limitations")
    if scan.limitations:
        for limitation in scan.limitations:
            _body(pdf, f"- {limitation}")
    else:
        _body(pdf, "No limitations were recorded for this scan.")

    _section(pdf, "Reproducibility")
    _body(pdf, f"Tool versions: {scan.tool_versions or 'none recorded'}")
    _body(pdf, f"Ruleset versions: {scan.ruleset_versions or 'none recorded'}")

    output = pdf.output()
    return bytes(output)


def _finding_block(pdf: Any, finding: Finding) -> None:
    colour = _SEVERITY_COLOUR.get(finding.severity.value, _MUTED)
    _heading(pdf, f"{finding.source_rule_id or finding.title}", size=11, colour=colour)
    _muted(pdf, f"{finding.severity.value} - {finding.confidence.value} - {_where(finding)}")
    if finding.description:
        _body(pdf, finding.description)
    if finding.recommendation:
        _body(pdf, f"Recommendation: {finding.recommendation}")
    pdf.ln(2)


def _where(finding: Finding) -> str:
    location = finding.code_location
    if location is not None and location.start_line is not None:
        return f"{location.file_path}:{location.start_line}"
    return finding.location or finding.asset_id


def _heading(
    pdf: Any, text: str, *, size: int = 13, colour: tuple[int, int, int] | None = None
) -> None:
    pdf.set_font("helvetica", style="B", size=size)
    pdf.set_text_color(*(colour or _HEADING_COLOUR))
    pdf.multi_cell(_CONTENT_WIDTH, size * 0.5, text)
    pdf.set_text_color(*_HEADING_COLOUR)


def _section(pdf: Any, text: str) -> None:
    pdf.ln(3)
    _heading(pdf, text, size=13)
    pdf.ln(1)


def _body(pdf: Any, text: str, *, colour: tuple[int, int, int] | None = None) -> None:
    pdf.set_font("helvetica", size=10)
    pdf.set_text_color(*(colour or _HEADING_COLOUR))
    pdf.multi_cell(_CONTENT_WIDTH, 5, text)
    pdf.set_text_color(*_HEADING_COLOUR)


def _muted(pdf: Any, text: str) -> None:
    _body(pdf, text, colour=_MUTED)


__all__ = ["PdfUnavailable", "build_pdf", "pdf_available", "render_pdf"]
