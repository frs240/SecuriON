"""SCA adapter over pip-audit.

This is the one adapter that reaches the network, and it reaches a public advisory
service rather than the target. The consequences are deliberate:

- ``requires_network=True`` on the descriptor, so the orchestrator and the report
  cannot describe it as a local check.
- It refuses to run unless the caller passes ``allow_advisory_network=True``
  (ADR-004: local-first, opt-in external services). The refusal message names the
  service and states what would be sent, so consent is informed.
- ``--fix`` is never passed. SecuriON reports an available upgrade; it does not
  modify the user's dependency set (SECURITY_TEST_MATRIX.md 5.3).
- pip-audit reports no severity. Every finding is therefore `unknown` rather than a
  guessed CVSS score, and the finding is `confirmed` only because an advisory was
  matched against an exact version.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterConfigError,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.adapters.traversal import DEFAULT_IGNORED_DIRS
from securion.core.subprocess import ExecutableNotFound, ExecutionTimeout, SafeRunner
from securion.models import (
    Confidence,
    Finding,
    Severity,
    ToolRunStatus,
    ValidationStatus,
)

ADAPTER_ID = "pip-audit"
ADAPTER_VERSION = "1.0.0"

#: The advisory service this adapter contacts, named in the consent message.
ADVISORY_SERVICE = "PyPI advisory database (via pip-audit)"

#: Manifest file names SCA understands today.
_MANIFEST_NAMES = ("requirements.txt", "requirements-dev.txt", "requirements-test.txt")
_MANIFEST_PREFIX = "requirements"

CONSENT_MESSAGE = (
    "Dependency analysis needs network access to the " + ADVISORY_SERVICE + ". "
    "Consent is required: passing --allow-advisory-network sends the package name and "
    "version of each direct dependency to that service and nothing else. No source "
    "code, path or file content leaves this machine. Re-run without it to skip this check."
)


@dataclass
class ScaRequest:
    """A local project to audit against an advisory database."""

    path: Path
    #: Explicit opt-in. Without it the adapter refuses and reports NOT_RUN.
    allow_advisory_network: bool = False
    service: str = "pypi"
    raw_dir: Path | None = None
    timeout: float = 300.0
    manifests: tuple[Path, ...] = field(default_factory=tuple)


class PipAuditAdapter(Adapter):
    """Audits Python dependency manifests against a public advisory database."""

    def __init__(
        self,
        *,
        runner: SafeRunner | None = None,
        executable: str = "pip-audit",
    ) -> None:
        super().__init__()
        self.runner = runner or SafeRunner()
        self.executable = executable

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="pip-audit",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.SCA}),
            target_types=frozenset({"codebase", "android_source"}),
            # Reaches a public advisory service, not the assessment target. Declared
            # honestly so it can never be presented as a fully local check.
            requires_network=True,
            active=False,
            executable_names=("pip-audit", "pip-audit.exe", "pip_audit"),
            execution_timeout_seconds=300.0,
            notes=(
                "Queries a public vulnerability database. Requires explicit consent; "
                "sends dependency names and versions only. Never modifies dependencies."
            ),
        )

    # -- availability ------------------------------------------------------

    def check_availability(self) -> Availability:
        """Detect the executable and its version. Performs no advisory lookup."""
        try:
            resolved = self.runner.resolve(self.executable)
        except ExecutableNotFound as exc:
            return Availability.unavailable(f"pip-audit not found: {exc}")
        try:
            result = self.runner.run([resolved, "--version"], timeout=30.0)
        except (ExecutionTimeout, ExecutableNotFound, OSError) as exc:
            return Availability.unavailable(f"pip-audit --version failed: {exc}")
        if not result.ok:
            return Availability.unavailable(
                f"pip-audit --version exited {result.returncode}: {result.stderr.strip()[:160]}"
            )
        version = _first_line(result.stdout) or "unknown"
        return Availability.available(found_at=resolved, version=version)

    def ruleset_version(self) -> str:
        """Advisory data is remote and not versioned locally; record the service."""
        return f"advisory-service:{ADVISORY_SERVICE}"

    # -- configuration -----------------------------------------------------

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        path = config.get("path")
        if path is not None and not Path(str(path)).exists():
            problems.append(f"target path does not exist: {path}")
        return problems

    def discover_manifests(self, root: Path) -> list[Path]:
        """Find dependency manifests without walking build output or vendored code."""
        if not root.is_dir():
            return []
        found: list[Path] = []
        for candidate in sorted(root.rglob("requirements*.txt")):
            if any(part in DEFAULT_IGNORED_DIRS for part in candidate.relative_to(root).parts):
                continue
            if candidate.name in _MANIFEST_NAMES or candidate.name.startswith(_MANIFEST_PREFIX):
                found.append(candidate)
        return found

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request)

        if not request.path.exists() or not request.path.is_dir():
            return AdapterResult.not_run(f"target path is not a directory: {request.path}")

        if not request.allow_advisory_network:
            return AdapterResult.not_run(CONSENT_MESSAGE)

        manifests = list(request.manifests) or self.discover_manifests(request.path)
        if not manifests:
            return AdapterResult.not_run(
                "no dependency manifest found (looked for requirements*.txt); "
                "dependency analysis skipped"
            )

        availability = self.check_availability()
        if not availability.is_available:
            return AdapterResult.not_run(f"pip-audit unavailable: {availability.reason}")

        combined = _merge_requirements(manifests)
        if not combined.read_text(encoding="utf-8").strip():
            return AdapterResult.not_run("dependency manifests contain no pinned requirements")

        argv = [
            availability.found_at or self.executable,
            "--requirement",
            str(combined),
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "--disable-pip",  # do not let pip resolve or reach the index
            "--vulnerability-service",
            request.service,
            # `--fix` is deliberately absent: SecuriON reports, it does not modify.
        ]
        try:
            completed = self.runner.run(argv, timeout=request.timeout, cwd=request.path)
        except ExecutionTimeout as exc:
            return AdapterResult.timeout(f"pip-audit exceeded {exc.timeout}s")
        except ExecutableNotFound as exc:
            return AdapterResult.not_run(f"pip-audit unavailable: {exc}")
        except OSError as exc:
            return AdapterResult.error(
                "PIP_AUDIT_LAUNCH_FAILED", f"could not launch pip-audit: {exc}"
            )

        try:
            payload = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            return AdapterResult.error(
                "PIP_AUDIT_UNPARSEABLE_OUTPUT",
                f"pip-audit exited {completed.returncode} with output that is not JSON",
                stderr=(completed.stderr or str(exc))[:2000],
            )

        # pip-audit exits 1 when it found vulnerabilities, which is a successful run.
        if completed.returncode not in (0, 1):
            return AdapterResult.error(
                "PIP_AUDIT_FAILED",
                f"pip-audit exited {completed.returncode}; the advisory service may be unreachable",
                stderr=(completed.stderr or "").strip()[:2000],
            )

        try:
            findings = self.parse(payload)
        except AdapterConfigError as exc:
            return AdapterResult.error(
                "PIP_AUDIT_UNEXPECTED_SCHEMA",
                f"pip-audit output did not match the expected schema: {exc}",
                stderr=(completed.stderr or "")[:2000],
            )
        raw_artifacts = self._persist_raw(request, completed.stdout)
        return AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=findings,
            evidence=[],
            raw_artifacts=raw_artifacts,
            message=f"{len(findings)} known-vulnerable dependency advisory(ies)",
            command=_sanitized_command(completed.command, request),
            stderr_excerpt=(completed.stderr or "")[:2000],
        )

    def _persist_raw(self, request: ScaRequest, stdout: str) -> dict[str, Path]:
        if request.raw_dir is None or not stdout:
            return {}
        request.raw_dir.mkdir(parents=True, exist_ok=True)
        path = request.raw_dir / "pip-audit.json"
        path.write_text(stdout, encoding="utf-8")
        return {"json": path}

    # -- normalization -----------------------------------------------------

    def parse(self, payload: object) -> list[Finding]:
        if not isinstance(payload, dict):
            raise AdapterConfigError("pip-audit output must be a JSON object")
        if "dependencies" not in payload:
            raise AdapterConfigError("pip-audit output has no 'dependencies' key")
        dependencies = payload.get("dependencies")
        if not isinstance(dependencies, list):
            raise AdapterConfigError("pip-audit 'dependencies' must be a list")

        service = self.ruleset_version()
        findings: list[Finding] = []
        # pip-audit can list the same advisory more than once for one package (it
        # appears once per affected range). Dedupe by (package, advisory) so a
        # single vulnerability does not inflate the finding count.
        seen: set[tuple[str, str]] = set()
        for dependency in dependencies:
            if not isinstance(dependency, dict):
                continue
            name = str(dependency.get("name") or "").strip()
            version = str(dependency.get("version") or "").strip()
            vulns = dependency.get("vulns")
            if not name or not isinstance(vulns, list):
                continue
            for advisory in vulns:
                if not isinstance(advisory, dict):
                    continue
                advisory_id = str(advisory.get("id") or "unknown-advisory")
                key = (name, advisory_id)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(_normalize(name, version, advisory, service))
        return findings


def _normalize(package: str, version: str, advisory: dict[str, Any], ruleset: str) -> Finding:
    advisory_id = str(advisory.get("id") or "unknown-advisory")
    aliases = [str(a) for a in (advisory.get("aliases") or [])]
    fix_versions = [str(v) for v in (advisory.get("fix_versions") or [])]
    description = " ".join(str(advisory.get("description") or "").split())

    recommendation = (
        f"Upgrade {package} to a fixed release: {', '.join(fix_versions)}. "
        "SecuriON has not changed any dependency; review the upgrade and its "
        "release notes before applying it."
        if fix_versions
        else (
            f"No fixed version is published for {package} {version}. Review the "
            "advisory, and consider replacing or removing the dependency."
        )
    )

    references: list[dict[str, Any]] = [
        {
            "standard": "pip-audit advisory",
            "id": advisory_id,
            "title": advisory_id,
            "ruleset": ruleset,
        }
    ]
    references += [
        {"standard": _alias_standard(alias), "id": alias, "title": alias} for alias in aliases
    ]

    return Finding(
        title=f"Vulnerable dependency: {package} {version} ({advisory_id})",
        description=description or f"{package} {version} matches advisory {advisory_id}.",
        impact=(
            "The installed version is affected by a known vulnerability. The exact "
            "impact depends on whether the vulnerable code path is reachable; the "
            "advisory text describes it."
        ),
        recommendation=recommendation,
        category="dependency",
        sub_category="known_vulnerability",
        asset_id=f"{package}=={version}",
        # A package has no source line. Both fields stay empty rather than being
        # filled with the package specifier, which would claim a location the
        # finding does not have. The asset id already identifies the component.
        location=None,
        code_location=None,
        # pip-audit publishes no severity; guessing one would be fabrication.
        severity=Severity.UNKNOWN,
        confidence=Confidence.HIGH,
        # An advisory matched against an exact version is evidence-backed.
        validation_status=ValidationStatus.CONFIRMED,
        source_adapter=ADAPTER_ID,
        source_rule_id=advisory_id,
        source_tool_version=None,
        references=references,
        cwe_ids=[],
    )


def _alias_standard(alias: str) -> str:
    if alias.upper().startswith("CVE-"):
        return "CVE"
    if alias.upper().startswith("GHSA-"):
        return "GitHub Security Advisory"
    if alias.upper().startswith("PYSEC-"):
        return "PyPA advisory"
    return "alias"


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def _merge_requirements(manifests: list[Path]) -> Path:
    """Combine manifests into one file next to the first, so one run covers all.

    Duplicates are dropped: pip-audit would otherwise report the same advisory
    twice and inflate the finding count.
    """
    seen: set[str] = set()
    lines: list[str] = []
    for manifest in manifests:
        try:
            content = manifest.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            key = stripped.split(";", 1)[0].split("#", 1)[0].strip().lower()
            if key in seen:
                continue
            seen.add(key)
            lines.append(stripped)

    target = manifests[0].parent / "securion-combined-requirements.txt"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def _sanitized_command(argv: list[str], request: ScaRequest) -> list[str]:
    """argv with the executable path and generated temp file reduced to placeholders."""
    if not argv:
        return []
    out = [Path(argv[0]).name]
    for index, arg in enumerate(argv[1:], start=1):
        previous = argv[index - 1]
        if previous == "--requirement":
            out.append("<combined-requirements>")
        elif arg.startswith(str(request.path)):
            out.append("<target>")
        else:
            out.append(arg)
    return out


def _coerce_request(request: object) -> ScaRequest:
    if isinstance(request, ScaRequest):
        return request
    if isinstance(request, (str, Path)):
        return ScaRequest(path=Path(request))
    if isinstance(request, dict):
        data = dict(request)
        path = data.get("path")
        if path is None:
            return ScaRequest(path=Path("__missing__"))
        raw_manifests = data.get("manifests") or ()
        return ScaRequest(
            path=Path(str(path)),
            allow_advisory_network=bool(data.get("allow_advisory_network", False)),
            service=str(data.get("service", "pypi")),
            raw_dir=Path(str(data["raw_dir"])) if data.get("raw_dir") else None,
            timeout=float(data.get("timeout", 300.0)),
            manifests=tuple(Path(str(m)) for m in raw_manifests),
        )
    raise TypeError("PipAuditAdapter.execute expects an ScaRequest or a mapping")
