"""Secret scanning — a SecuriON-owned check, not a wrapped binary.

The blueprint lists Gitleaks as a *candidate*. It is not adopted (ADR-016): the
detection logic here is a superset of what redaction already needs, it adds no
subprocess and no install step, and it lets SecuriON guarantee the property that
matters most — the matched value never leaves this function.

Guarantees:

- The secret value is never placed in a finding, an evidence record, a message or
  any artifact. Only its location and type are reported.
- Evidence is marked sensitive and excluded from exports by default.
- No raw-output artifact is written, because a dump of a secrets scan is itself a
  secret store.
- Credentials are never validated against a live service.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.adapters.traversal import collect, read_text_safely
from securion.evidence.redact import Redactor
from securion.models import (
    CodeLocation,
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
    ToolRunStatus,
    ValidationStatus,
)

ADAPTER_ID = "securion-secrets"
ADAPTER_VERSION = "1.0.0"

#: Values that look like a token but are documentation placeholders.
_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "your_api_key_here",
        "your_api_key",
        "changeme",
        "change_me",
        "replace_me",
        "xxx",
        "xxxx",
        "xxxxx",
        "todo",
        "example",
        "placeholder",
        "dummy",
        "fake",
        "test",
        "none",
        "null",
        "undefined",
        "redacted",
        "password",
        "secret",
        "token",
        "apikey",
        "api_key",
        "your_token_here",
    }
)

#: Patterns that indicate the value is an indirection, not a literal secret.
_INDIRECTION = re.compile(
    r"(?i)(os\.environ|os\.getenv|process\.env|System\.getenv|getenv\(|ENV\[|"
    r"\$\{|%\(|\{\{|getenv|secretKeyRef|valueFrom)"
)


@dataclass(frozen=True)
class _Rule:
    """One secret pattern and how to describe it without revealing the value."""

    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    confidence: Confidence
    description: str
    recommendation: str
    group: int = 0
    #: Reject a match when its value looks like a placeholder or indirection.
    validate: bool = True


_CREDENTIAL_CWES = ["CWE-798"]

_RULES: tuple[_Rule, ...] = (
    _Rule(
        rule_id="securion.secret.private-key",
        title="Private key committed to the repository",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
            re.MULTILINE,
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description=(
            "A private key block was found in a tracked file. Anyone with repository "
            "access can use it to impersonate the holder or decrypt its traffic."
        ),
        recommendation=(
            "Revoke and rotate the key immediately, remove it from version control "
            "history, and load it at run time from a secret store."
        ),
        validate=False,
    ),
    _Rule(
        rule_id="securion.secret.aws-access-key",
        title="AWS access key id",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description=(
            "An AWS access key identifier appears in source. Combined with a secret "
            "key it grants access to whatever the identity is allowed to touch."
        ),
        recommendation=(
            "Deactivate the key in IAM, issue a replacement, and move credentials to "
            "an instance role or the environment."
        ),
    ),
    _Rule(
        rule_id="securion.secret.github-token",
        title="GitHub token",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description=(
            "A GitHub token is embedded in the repository. Depending on its scopes it "
            "can read or modify repositories, packages and workflows."
        ),
        recommendation="Revoke the token in GitHub settings and inject it from CI secrets.",
    ),
    _Rule(
        rule_id="securion.secret.slack-token",
        title="Slack token",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        description=(
            "A Slack token is committed. It can allow reading messages and files, or "
            "posting as the workspace app."
        ),
        recommendation="Revoke the token in the Slack app configuration and rotate it.",
    ),
    _Rule(
        rule_id="securion.secret.stripe-key",
        title="Stripe secret key",
        pattern=re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description=(
            "A live Stripe secret key is committed. It can create charges, issue "
            "refunds and read customer payment data."
        ),
        recommendation="Roll the key in the Stripe dashboard and load it from the environment.",
    ),
    _Rule(
        rule_id="securion.secret.google-api-key",
        title="Google API key",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description=(
            "A Google API key appears in source. An unrestricted key can be used to "
            "consume quota or reach enabled APIs from anywhere."
        ),
        recommendation=(
            "Restrict the key by API and by application, and prefer a service account "
            "with short-lived credentials."
        ),
    ),
    _Rule(
        rule_id="securion.secret.jwt",
        title="JSON Web Token",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description=(
            "A serialized JWT is present in source. If it is still valid it may grant "
            "the bearer access until it expires."
        ),
        recommendation=(
            "Treat a committed JWT as compromised: rotate the signing key or revoke "
            "the session it represents."
        ),
    ),
    _Rule(
        rule_id="securion.secret.generic-credential",
        title="Hardcoded credential assignment",
        pattern=re.compile(
            r"""(?i)(?<![A-Za-z0-9])
                 (?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|
                 auth[_-]?token|client[_-]?secret|private[_-]?key)
                 \s*[:=]\s*
                 (['"])([^'"\n]{8,})\1""",
            re.VERBOSE,
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        description=(
            "A credential is assigned a literal value in source. The value is readable "
            "by anyone with repository access and lives on in version history."
        ),
        recommendation=(
            "Move the value into a secret store and reference it through the "
            "environment; then rotate it."
        ),
        group=2,
    ),
)


@dataclass
class SecretsRequest:
    """A local directory to scan. Never a URL: this adapter is offline by design."""

    path: Path
    raw_dir: Path | None = None
    max_file_bytes: int = 2 * 1024 * 1024
    max_files: int = 20_000
    rules: tuple[_Rule, ...] = _RULES


class SecretsAdapter(Adapter):
    """Scans a local tree for committed credentials."""

    def __init__(self, *, redactor: Redactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor or Redactor()

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="SecuriON secrets scanner",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.SECRETS}),
            target_types=frozenset({"codebase", "android_source", "android_apk"}),
            requires_network=False,
            active=False,
            executable_names=(),  # no external tool: nothing to install
            execution_timeout_seconds=120.0,
            notes=(
                "Built-in pattern scanner. Matched values are never recorded; findings "
                "carry the location and the credential type only."
            ),
        )

    def check_availability(self) -> Availability:
        """Always available: there is no external engine to locate."""
        return Availability.available(found_at="built-in", version=ADAPTER_VERSION)

    def ruleset_version(self) -> str:
        return f"builtin:{ADAPTER_VERSION}:{len(_RULES)}rules"

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        path = config.get("path")
        if path is not None and not Path(str(path)).exists():
            problems.append(f"target path does not exist: {path}")
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request)
        if not request.path.exists() or not request.path.is_dir():
            return AdapterResult.not_run(f"target path is not a directory: {request.path}")

        report = collect(
            request.path,
            max_file_bytes=request.max_file_bytes,
            max_files=request.max_files,
        )

        findings: list[Finding] = []
        evidence: list[Evidence] = []
        for target in report.targets:
            text = read_text_safely(target.absolute, max_bytes=request.max_file_bytes)
            if text is None:
                report.skipped_files.append(target.relative)
                report.skipped_reasons[target.relative] = "unreadable"
                continue
            for finding, record in self._scan_file(target.relative, text, request.rules):
                findings.append(finding)
                evidence.append(record)

        if not report.targets and report.skipped_files:
            # Report the skips even when nothing was scanned: a NOT_RUN that hides
            # which files were declined is not actionable.
            not_run = AdapterResult.not_run(
                f"no scannable text files found ({len(report.skipped_files)} file(s) skipped)"
            )
            not_run.skipped_files = sorted(report.skipped_files)
            not_run.skipped_reasons = dict(report.skipped_reasons)
            return not_run

        return AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=findings,
            evidence=evidence,
            # No raw artifact: the raw output would be the secrets themselves.
            raw_artifacts={},
            message=(
                f"{len(findings)} credential finding(s) in {len(report.targets)} file(s)"
                + (f"; {len(report.skipped_files)} file(s) skipped" if report.skipped_files else "")
            ),
            command=["<builtin:securion.secrets>"],
            skipped_files=sorted(report.skipped_files),
            skipped_reasons=dict(report.skipped_reasons),
        )

    def scan_text(
        self, relative: str, text: str, rules: tuple[_Rule, ...] | None = None
    ) -> list[tuple[Finding, Evidence]]:
        """Scan one text blob.

        Public so another adapter can reuse the detection and, more importantly, the
        guarantee that the matched value is never recorded. Pass ``rules`` to narrow
        the sweep; the default is the full rule set.
        """
        return self._scan_file(relative, text, rules or _RULES)

    def _scan_file(
        self, relative: str, text: str, rules: tuple[_Rule, ...]
    ) -> list[tuple[Finding, Evidence]]:
        results: list[tuple[Finding, Evidence]] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if _INDIRECTION.search(line):
                # The line reads the value from the environment: nothing is embedded.
                continue
            for rule in rules:
                for match in rule.pattern.finditer(line):
                    value = match.group(rule.group) if rule.group else match.group(0)
                    if rule.validate and _is_placeholder(value):
                        continue
                    results.append(
                        self._build(rule, relative, line_number, match.start(rule.group or 0) + 1)
                    )
        return _dedupe(results)

    def _build(
        self, rule: _Rule, relative: str, line_number: int, column: int
    ) -> tuple[Finding, Evidence]:
        location = CodeLocation(
            file_path=relative,
            start_line=line_number,
            end_line=line_number,
            start_column=column,
        )
        finding = Finding(
            title=rule.title,
            description=rule.description,
            impact=(
                "A credential in version control stays readable in history even after "
                "it is deleted from the working tree."
            ),
            recommendation=rule.recommendation,
            category="secrets",
            sub_category=rule.rule_id.rsplit(".", 1)[-1],
            asset_id=relative,
            location=relative,
            code_location=location,
            severity=rule.severity,
            confidence=rule.confidence,
            validation_status=ValidationStatus.POTENTIAL,
            source_adapter=ADAPTER_ID,
            source_rule_id=rule.rule_id,
            source_tool_version=ADAPTER_VERSION,
            cwe_ids=list(_CREDENTIAL_CWES),
        )
        evidence = Evidence(
            kind=EvidenceKind.CODE_LOCATION,
            finding_id=finding.finding_id,
            summary=(
                f"{rule.title} detected at {relative}:{line_number}. "
                "The matched value is withheld from this record."
            ),
            # Field names only — never the value, and never a value-shaped string.
            redactions=["secret_value"],
            sensitive=True,
        )
        return finding, evidence

    # -- parse -------------------------------------------------------------

    def parse(self, payload: object) -> list[Finding]:
        """Re-scan when handed a request; read the findings when handed a result."""
        if isinstance(payload, dict):
            if "findings" in payload:
                return list(payload["findings"])
            return self.execute(payload).findings
        if isinstance(payload, (SecretsRequest, Path, str)):
            return self.execute(payload).findings
        raise TypeError("SecretsAdapter.parse expects a request, a path name, or a result mapping")


def _coerce_request(request: object) -> SecretsRequest:
    if isinstance(request, SecretsRequest):
        return request
    if isinstance(request, (str, Path)):
        return SecretsRequest(path=Path(request))
    if isinstance(request, dict):
        data = dict(request)
        path = data.get("path")
        if path is None:
            return SecretsRequest(path=Path("__missing__"))
        return SecretsRequest(
            path=Path(str(path)),
            raw_dir=Path(str(data["raw_dir"])) if data.get("raw_dir") else None,
            max_file_bytes=int(str(data.get("max_file_bytes", 2 * 1024 * 1024))),
            max_files=int(str(data.get("max_files", 20_000))),
        )
    raise TypeError("SecretsAdapter.execute expects a SecretsRequest or a mapping")


def _is_placeholder(value: str) -> bool:
    """A placeholder is not a leaked credential; reporting it is a false positive."""
    stripped = value.strip().strip("'\"")
    lowered = stripped.lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if len(set(stripped)) <= 2:  # "****", "xxxx"
        return True
    return any(marker in lowered for marker in ("your_", "_here", "change_me", "replace_"))


def relocate_finding(finding: Finding, container: str) -> Finding:
    """Point a finding at ``container!path``, as an entry inside an archive.

    Used by the APK adapter: a finding inside a packaged file belongs to the APK, and
    the asset must say so while the location keeps the inner path.
    """
    asset = f"{container}!{finding.code_location.file_path if finding.code_location else 'unknown'}"
    return finding.model_copy(update={"asset_id": asset, "location": asset})


def _dedupe(pairs: list[tuple[Finding, Evidence]]) -> list[tuple[Finding, Evidence]]:
    """One finding per rule per line: a line can match several groups of one pattern."""
    seen: set[tuple[str, str, int]] = set()
    out: list[tuple[Finding, Evidence]] = []
    for finding, evidence in pairs:
        location = finding.code_location
        key = (
            finding.source_rule_id or "",
            location.file_path if location else "",
            location.start_line if location else 0,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append((finding, evidence))
    return out
