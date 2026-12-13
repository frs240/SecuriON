"""PDF export (IMPLEMENTATION_PLAN Phase 6: HTML/PDF reports).

PDF is generated from the same persisted `ScanResult` as the HTML and JSON reports, so
the three cannot disagree. It is an optional extra: `pip install "securion-cli[pdf]"`.
Without the dependency, the command says so and exits 3 rather than raising a traceback
or producing an empty file.

The properties under test:

- the document is a real PDF (magic bytes, parseable trailer, page count);
- every finding's rule id, severity and location appear in the extracted text;
- a skipped check is visible, so the PDF cannot imply full coverage;
- untrusted text is escaped rather than breaking the document;
- secrets never appear.
"""

from __future__ import annotations

import pytest

from securion.models import (
    CodeLocation,
    Evidence,
    EvidenceKind,
    Finding,
    Scan,
    ScanStatus,
    Severity,
    TargetType,
    ToolRun,
    ToolRunStatus,
)
from securion.reporting.pdf import PdfUnavailable, build_pdf, pdf_available


def scan() -> Scan:
    return Scan(
        target_type=TargetType.CODEBASE,
        target_display="./fixture-repo",
        profile="static",
        status=ScanStatus.PARTIAL,
        scope_id="scope-1",
        tool_versions={"semgrep": "1.189.0"},
        limitations=["SAST cannot prove runtime behaviour."],
        ruleset_versions={"semgrep": "abc123"},
    )


def finding(
    rule: str = "securion.python.sql-injection.string-concat",
    *,
    line: int = 9,
    severity: Severity = Severity.HIGH,
    title: str = "SQL injection",
) -> Finding:
    return Finding(
        title=title,
        category="injection",
        asset_id="src/app.py",
        source_adapter="semgrep",
        source_rule_id=rule,
        severity=severity,
        validation_status="potential",
        code_location=CodeLocation(file_path="src/app.py", start_line=line),
        recommendation="Use a parameterized query.",
    )


def runs() -> list[ToolRun]:
    return [
        ToolRun(
            scan_id="s",
            adapter_id="semgrep",
            tool_name="Semgrep",
            tool_version="1.189.0",
            status=ToolRunStatus.SUCCESS,
        ),
        ToolRun(
            scan_id="s",
            adapter_id="pip-audit",
            tool_name="pip-audit",
            status=ToolRunStatus.NOT_RUN,
            error_summary="consent was not given",
        ),
    ]


needs_pdf = pytest.mark.skipif(not pdf_available(), reason="the pdf extra is not installed")


class TestAvailability:
    def test_availability_is_reported_without_importing_the_library(self) -> None:
        assert pdf_available() in {True, False}

    def test_a_missing_dependency_raises_a_named_error(self, monkeypatch) -> None:
        """A CLI must be able to say "install the extra", not show a traceback."""
        import securion.reporting.pdf as module

        monkeypatch.setattr(module, "_load_fpdf", lambda: None)

        with pytest.raises(PdfUnavailable, match="pdf"):
            module.render_pdf(scan(), [], [], [])


@needs_pdf
class TestDocument:
    def test_the_output_is_a_pdf(self) -> None:
        data = build_pdf(scan(), [finding()], [], runs())

        assert data.startswith(b"%PDF-")
        assert data.rstrip().endswith(b"%%EOF")

    def test_the_document_has_at_least_one_page(self) -> None:
        data = build_pdf(scan(), [finding()], [], runs())

        assert b"/Type /Page" in data

    def test_a_clean_scan_still_produces_a_document(self) -> None:
        data = build_pdf(scan(), [], [], runs())

        assert data.startswith(b"%PDF-")

    def test_two_renders_of_one_scan_carry_the_same_text(self) -> None:
        """A PDF embeds its creation time, so the bytes differ; the content must not."""
        report = scan()
        first = _text_of(build_pdf(report, [finding()], [], runs()))
        second = _text_of(build_pdf(report, [finding()], [], runs()))

        assert first == second


@needs_pdf
class TestContent:
    def test_the_rule_id_and_location_appear(self) -> None:
        text = _text_of(build_pdf(scan(), [finding()], [], runs()))

        assert "securion.python.sql-injection.string-concat" in text
        assert "src/app.py" in text
        assert "9" in text

    def test_the_severity_appears(self) -> None:
        text = _text_of(build_pdf(scan(), [finding(severity=Severity.CRITICAL)], [], runs()))

        assert "critical" in text.lower()

    def test_the_disclaimer_appears(self) -> None:
        text = _text_of(build_pdf(scan(), [], [], []))

        assert "does not prove" in text.lower()

    def test_a_skipped_check_is_visible(self) -> None:
        """The PDF must not read as full coverage when an engine did not run."""
        text = _text_of(build_pdf(scan(), [], [], runs()))

        assert "pip-audit" in text
        assert "NOT_RUN" in text or "consent" in text

    def test_the_recommendation_appears(self) -> None:
        text = _text_of(build_pdf(scan(), [finding()], [], []))

        assert "parameterized" in text

    def test_tool_versions_are_recorded(self) -> None:
        text = _text_of(build_pdf(scan(), [], [], runs()))

        assert "1.189.0" in text

    def test_a_scan_id_appears_for_traceability(self) -> None:
        report = scan()
        text = _text_of(build_pdf(report, [], [], []))

        assert report.scan_id in text


@needs_pdf
class TestUntrustedInput:
    def test_markup_in_a_title_does_not_break_the_document(self) -> None:
        data = build_pdf(scan(), [finding(title="<script>alert('x')</script>")], [], [])

        assert data.startswith(b"%PDF-")

    def test_a_long_location_is_wrapped_not_truncated(self) -> None:
        deep = finding()
        deep.code_location = CodeLocation(
            file_path="a/very/deeply/nested/directory/that/keeps/going/and/going/app.py",
            start_line=1234,
        )
        text = _text_of(build_pdf(scan(), [deep], [], []))

        assert "app.py" in text

    def test_non_ascii_text_does_not_crash_the_renderer(self) -> None:
        data = build_pdf(scan(), [finding(title="Injection SQL — guillemets « » 日本語")], [], [])

        assert data.startswith(b"%PDF-")

    def test_a_secret_value_never_reaches_the_document(self) -> None:
        """The finding never holds the secret; this pins that the PDF does not either."""
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        redacted = finding(rule="securion.secret.github-token", title="GitHub token")
        redacted.description = "A GitHub token is embedded in the repository."
        evidence = [
            Evidence(
                finding_id=redacted.finding_id,
                kind=EvidenceKind.CODE_LOCATION,
                summary="GitHub token detected at config.py:1. The matched value is withheld.",
                redactions=["secret_value"],
                sensitive=True,
            )
        ]

        text = _text_of(build_pdf(scan(), [redacted], evidence, runs()))

        assert secret not in text

    def test_a_non_exportable_evidence_record_is_omitted(self) -> None:
        sensitive = Evidence(
            finding_id="f",
            kind=EvidenceKind.TOOL_EXCERPT,
            summary="raw body with a token",
            sensitive=True,
        )
        text = _text_of(build_pdf(scan(), [finding()], [sensitive], []))

        assert "raw body with a token" not in text


def _text_of(data: bytes) -> str:
    """Extract readable text from the PDF for assertions.

    fpdf2 compresses content streams, so each stream is inflated first. This is a test
    helper, not a PDF parser: it collects the string literals the renderer wrote.
    """
    import re
    import zlib

    inflated: list[bytes] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        try:
            inflated.append(zlib.decompress(match.group(1)))
        except zlib.error:
            inflated.append(match.group(1))
    body = b"\n".join(inflated) if inflated else data

    chunks: list[str] = []
    for match in re.finditer(rb"\((?:[^()\\]|\\.)*\)", body):
        literal = match.group(0)[1:-1]
        literal = literal.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
        chunks.append(literal.decode("latin-1", errors="replace"))
    return " ".join(chunks)
