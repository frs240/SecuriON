"""OWASP-independent SAST adapter over Semgrep.

Why Semgrep (docs/ADR_IMPLEMENTATION.md ADR-015): stable JSON output carrying
file path, line and column, permissively licensed, runs offline, and works on
Windows and Linux.

Two deliberate choices:

- SecuriON vendors its own rule pack in ``rules/`` rather than fetching a registry
  pack at run time. A scan then never depends on the network, and the ruleset hash
  recorded with the scan identifies exactly what ran.
- ``--metrics=off`` is always passed: no telemetry by default (PRD section 8).
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from hashlib import sha256
from importlib import resources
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
from securion.core.subprocess import ExecutableNotFound, ExecutionTimeout, SafeRunner
from securion.models import (
    CodeLocation,
    Confidence,
    Finding,
    Severity,
    ToolRunStatus,
    ValidationStatus,
)

ADAPTER_ID = "semgrep"
ADAPTER_VERSION = "1.0.0"

#: Semgrep severity -> SecuriON severity. Semgrep has no `critical`: claiming one
#: would be inventing a judgement the engine did not make.
_SEVERITY_MAP: dict[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "info": Severity.LOW,
    "inventory": Severity.INFORMATIONAL,
    "experiment": Severity.UNKNOWN,
}

#: Rule metadata confidence -> SecuriON confidence.
_CONFIDENCE_MAP: dict[str, Confidence] = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}

#: When the rule does not state a confidence, infer it from severity alone.
_SEVERITY_CONFIDENCE: dict[Severity, Confidence] = {
    Severity.HIGH: Confidence.MEDIUM,
    Severity.MEDIUM: Confidence.MEDIUM,
    Severity.LOW: Confidence.LOW,
    Severity.INFORMATIONAL: Confidence.LOW,
    Severity.UNKNOWN: Confidence.LOW,
}

#: Semgrep returns this placeholder when snippet text requires a Semgrep account.
_PLACEHOLDER = "requires login"

DEFAULT_RULE_PACK = Path(resources.files("securion.rules") / "python" / "security.yaml")


@dataclass
class SemgrepRequest:
    """What to scan. A local path only: this adapter never touches a network."""

    path: Path
    rules: Path | None = None
    raw_dir: Path | None = None
    timeout: float = 300.0
    max_target_bytes: int | None = None
    exclude: tuple[str, ...] = ()


class SemgrepAdapter(Adapter):
    """Runs Semgrep with SecuriON's rule pack and normalizes the JSON output."""

    def __init__(
        self,
        *,
        runner: SafeRunner | None = None,
        executable: str = "semgrep",
        rule_pack: Path | None = None,
    ) -> None:
        super().__init__()
        self.runner = runner or SafeRunner()
        self.executable = executable
        self.rule_pack = rule_pack or DEFAULT_RULE_PACK
        self._availability: Availability | None = None

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="Semgrep",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.SAST}),
            target_types=frozenset({"codebase", "android_source"}),
            requires_network=False,
            active=False,
            executable_names=("semgrep", "semgrep.exe", "pysemgrep"),
            execution_timeout_seconds=300.0,
            notes="Static analysis over a local directory. Never sends code anywhere.",
        )

    # -- availability ------------------------------------------------------

    def check_availability(self) -> Availability:
        """Detect the executable and read its version. Executes no scan.

        The result is cached: querying the version spawns a full Semgrep process
        that takes seconds to start, and the version cannot change mid-run. Without
        the cache a single scan would pay that cost three times (planning, the run,
        and the version query inside ``execute``).
        """
        if self._availability is not None:
            return self._availability
        self._availability = self._probe_availability()
        return self._availability

    def _probe_availability(self) -> Availability:
        try:
            resolved = self.runner.resolve(self.executable)
        except ExecutableNotFound as exc:
            return Availability.unavailable(f"semgrep not found: {exc}")

        try:
            result = self.runner.run([resolved, "--version"], timeout=30.0)
        except (ExecutionTimeout, ExecutableNotFound, OSError) as exc:
            return Availability.unavailable(f"semgrep --version failed: {exc}")

        if not result.ok:
            return Availability.unavailable(
                f"semgrep --version exited {result.returncode}: {result.stderr.strip()[:160]}"
            )
        version = _parse_version(result.stdout) or "unknown"
        if not self.rule_pack.exists():
            return Availability.unavailable(f"rule pack missing: {self.rule_pack}")
        return Availability.available(found_at=resolved, version=version)

    def ruleset_version(self) -> str:
        """Hash of the rule pack, so a scan records exactly which rules ran."""
        if not self.rule_pack.exists():
            return "unavailable"
        digest = sha256(self.rule_pack.read_bytes()).hexdigest()
        return f"sha256:{digest[:16]}"

    # -- configuration -----------------------------------------------------

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        path = config.get("path")
        if path is not None and not Path(str(path)).exists():
            problems.append(f"target path does not exist: {path}")
        rules = config.get("rules")
        if rules is not None and not Path(str(rules)).exists():
            problems.append(f"rule pack does not exist: {rules}")
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        """Run the scan. Every failure path returns NOT_RUN or ERROR, never PASS."""
        request = _coerce_request(request, self.rule_pack)

        if not request.path.exists() or not request.path.is_dir():
            return AdapterResult.not_run(f"target path is not a directory: {request.path}")

        rules = request.rules or self.rule_pack
        if not rules.exists():
            return AdapterResult.not_run(f"rule pack not found: {rules}")

        availability = self.check_availability()
        if not availability.is_available:
            return AdapterResult.not_run(f"semgrep unavailable: {availability.reason}")

        targets = self._collect_targets(request)
        if not targets:
            return AdapterResult.not_run(f"no scannable source files found under {request.path}")

        argv = self._build_argv(availability, request, rules, targets)
        try:
            completed = self.runner.run(argv, timeout=request.timeout, cwd=request.path)
        except ExecutionTimeout as exc:
            return AdapterResult.timeout(f"semgrep exceeded {exc.timeout}s on {request.path.name}")
        except ExecutableNotFound as exc:
            return AdapterResult.not_run(f"semgrep unavailable: {exc}")
        except OSError as exc:
            return AdapterResult.error("SEMGREP_LAUNCH_FAILED", f"could not launch semgrep: {exc}")

        # Semgrep exits 1 when it found something, so a non-zero exit is not by
        # itself a failure. Only trust the JSON: if it will not parse, the run failed.
        try:
            payload = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            return AdapterResult.error(
                "SEMGREP_UNPARSEABLE_OUTPUT",
                f"semgrep exited {completed.returncode} with output that is not JSON",
                stderr=completed.stderr or str(exc),
            )

        if completed.returncode not in (0, 1):
            return AdapterResult.error(
                "SEMGREP_FAILED",
                f"semgrep exited {completed.returncode}",
                stderr=completed.stderr.strip()[:2000],
            )

        findings = self.parse(payload)
        raw_artifacts = self._persist_raw(request, completed.stdout)

        engine_errors = payload.get("errors") or []
        status = ToolRunStatus.PARTIAL if engine_errors else ToolRunStatus.SUCCESS
        message = (
            f"{len(findings)} finding(s)"
            if not engine_errors
            else f"{len(findings)} finding(s); {len(engine_errors)} engine error(s)"
        )
        return AdapterResult(
            status=status,
            findings=findings,
            evidence=[],
            raw_artifacts=raw_artifacts,
            message=message,
            stderr_excerpt=(completed.stderr or "")[:2000],
            command=_sanitized_command(completed.command),
        )

    def _build_argv(
        self,
        availability: Availability,
        request: SemgrepRequest,
        rules: Path,
        targets: list[Path],
    ) -> list[str]:
        """Build the command line, naming every file to scan.

        Semgrep, when run inside a git repository, scans only files git tracks — even
        with ``--no-git-ignore``. Pointing it at ``.`` therefore misses new or
        untracked files, which is exactly the state of a working tree under
        development, and the scan would silently report nothing for them.

        Naming the files explicitly means what the operator pointed at is what gets
        scanned, and SecuriOn's own traversal (size limits, symlinks, ignored
        directories) is what decides scope.
        """
        argv = [
            availability.found_at or self.executable,
            "--config",
            str(rules),
            "--json",
            "--quiet",
            "--no-git-ignore",
            "--metrics=off",  # no telemetry
        ]
        if request.max_target_bytes is not None:
            argv += ["--max-target-bytes", str(request.max_target_bytes)]
        for pattern in request.exclude:
            argv += ["--exclude", pattern]
        argv += [str(path) for path in targets]
        return argv

    def _collect_targets(self, request: SemgrepRequest) -> list[Path]:
        """Select the files to scan, using SecuriOn's own traversal rules.

        Returned relative to the scan root, because that is the cwd the engine runs
        in and what it echoes back as a result path. An absolute argument makes the
        engine report an absolute path, which then cannot be expressed relative to
        the scan root and would be reported as an unusable location.
        """
        from securion.adapters.traversal import collect

        report = collect(
            request.path,
            max_file_bytes=request.max_target_bytes or 2 * 1024 * 1024,
        )
        return [Path(target.relative) for target in report.targets]

    def _persist_raw(self, request: SemgrepRequest, stdout: str) -> dict[str, Path]:
        """Store the engine's own output so a finding can be traced back to it."""
        if request.raw_dir is None or not stdout:
            return {}
        request.raw_dir.mkdir(parents=True, exist_ok=True)
        path = request.raw_dir / "semgrep.json"
        path.write_text(stdout, encoding="utf-8")
        return {"json": path}

    # -- normalization -----------------------------------------------------

    def parse(self, payload: object) -> list[Finding]:
        """Convert Semgrep results into findings, preserving source locations."""
        if not isinstance(payload, dict):
            raise AdapterConfigError("semgrep output must be a JSON object")
        if "results" not in payload:
            raise AdapterConfigError("semgrep output has no 'results' key")

        raw_results = payload.get("results")
        if not isinstance(raw_results, list):
            raise AdapterConfigError("semgrep 'results' must be a list")

        engine_version = str(payload.get("version") or "unknown")
        ruleset = self.ruleset_version()
        findings: list[Finding] = []
        for raw in raw_results:
            if not isinstance(raw, dict):
                continue
            finding = self._normalize(raw, engine_version, ruleset)
            if finding is not None:
                findings.append(finding)
        return findings

    def _normalize(self, raw: dict[str, Any], engine_version: str, ruleset: str) -> Finding | None:
        extra = raw.get("extra") or {}
        metadata = extra.get("metadata") or {}
        raw_path = raw.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            return None

        start = raw.get("start") or {}
        end = raw.get("end") or {}
        location = _build_location(raw_path, start, end)

        severity = _SEVERITY_MAP.get(str(extra.get("severity", "")).lower(), Severity.UNKNOWN)
        confidence = _CONFIDENCE_MAP.get(
            str(metadata.get("confidence", "")).lower(),
            _SEVERITY_CONFIDENCE.get(severity, Confidence.LOW),
        )
        rule_id = _strip_config_prefix(str(raw.get("check_id") or ""))

        return Finding(
            title=rule_id or "Semgrep rule match",
            description=_clean_text(extra.get("message")) or "Semgrep rule match",
            impact=_clean_text(metadata.get("impact")),
            recommendation=_clean_text(metadata.get("recommendation")),
            category=str(metadata.get("category") or "sast"),
            sub_category=_optional_str(metadata.get("sub_category")),
            asset_id=location.file_path,
            location=location.file_path,
            code_location=location,
            severity=severity,
            confidence=confidence,
            # A pattern match is a signal that needs review, not a proven exploit.
            validation_status=ValidationStatus.POTENTIAL,
            source_adapter=ADAPTER_ID,
            source_rule_id=rule_id or None,
            source_tool_version=engine_version,
            references=_build_references(metadata),
            cwe_ids=_extract_cwes(metadata),
        )


def _sanitized_command(argv: list[str]) -> list[str]:
    """argv with the absolute executable path reduced to its name.

    A recorded command must not embed the machine's directory layout, and the
    adapter is the one place that knows which arguments are safe to keep.
    """
    if not argv:
        return []
    return [Path(argv[0]).name, *argv[1:]]


def _coerce_request(request: object, default_rules: Path) -> SemgrepRequest:
    """Accept a typed request or a plain mapping, so callers need not import this type."""
    if isinstance(request, SemgrepRequest):
        return request
    if isinstance(request, dict):
        data = dict(request)
        raw_path = data.get("path")
        if raw_path is None:
            return SemgrepRequest(path=Path("__missing__"))
        return SemgrepRequest(
            path=Path(str(raw_path)),
            rules=Path(str(data["rules"])) if data.get("rules") else default_rules,
            raw_dir=Path(str(data["raw_dir"])) if data.get("raw_dir") else None,
            timeout=float(data.get("timeout", 300.0)),
            max_target_bytes=(
                int(str(data["max_target_bytes"])) if data.get("max_target_bytes") else None
            ),
            exclude=tuple(str(x) for x in data.get("exclude", ())),
        )
    raise TypeError("SemgrepAdapter.execute expects a SemgrepRequest or a mapping")


def _parse_version(stdout: str) -> str | None:
    for line in stdout.splitlines():
        candidate = line.strip()
        if candidate and candidate[0].isdigit():
            return candidate
    return None


def _strip_config_prefix(check_id: str) -> str:
    """Drop the config path Semgrep prepends when ``--config`` is a file path.

    Semgrep reports ``D.Document.Project.x.rules.python.securion.<rule>`` for a
    local config file, and after the rule pack moved into the package it reports
    ``securion.rules.python.securion.<rule>`` or a site-packages path ending the same
    way. Taking the text after the *last* ``securion.`` drops the path in every
    case, including one whose directory is itself named ``securion``. The rule id
    must stay portable across machines: the fingerprint depends on it.
    """
    marker = "securion."
    index = check_id.rfind(marker)
    if index == -1:
        return check_id
    return check_id[index:]


def _build_location(raw_path: str, start: Any, end: Any) -> CodeLocation:
    posix_path = raw_path.replace("\\", "/").lstrip("./")
    data: dict[str, Any] = {"file_path": posix_path}
    if isinstance(start, dict) and isinstance(start.get("line"), int):
        data["start_line"] = start["line"]
        if isinstance(start.get("col"), int) and start["col"] > 0:
            data["start_column"] = start["col"]
    if isinstance(end, dict):
        if isinstance(end.get("line"), int):
            data["end_line"] = end["line"]
        if isinstance(end.get("col"), int) and end["col"] > 0:
            data["end_column"] = end["col"]
    try:
        return CodeLocation(**data)
    except ValueError:
        # A path that normalises outside the scan root, or an impossible range:
        # record the file without pretending to know where in it the issue is.
        return CodeLocation(file_path=_safe_relative(posix_path))


def _safe_relative(posix_path: str) -> str:
    cleaned = posix_path.lstrip("/")
    if len(cleaned) > 1 and cleaned[1] == ":":
        cleaned = cleaned[2:].lstrip("/")
    return cleaned or "unknown"


def _clean_text(value: Any) -> str:
    """Normalize rule text, dropping Semgrep's account-only placeholders."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or text.lower() == _PLACEHOLDER:
        return ""
    return " ".join(text.split())


def _optional_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _extract_cwes(metadata: dict[str, Any]) -> list[str]:
    raw = metadata.get("cwe")
    if raw is None:
        return []
    values = [raw] if isinstance(raw, str) else list(raw) if isinstance(raw, list) else []
    out: list[str] = []
    for item in values:
        text = str(item)
        code = text.split(":", 1)[0].strip()
        if code.upper().startswith("CWE-"):
            out.append(code.upper())
    return sorted(set(out))


def _build_references(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """Standards the rule itself cites. Never invented."""
    references: list[dict[str, Any]] = []
    owasp = metadata.get("owasp")
    owasp_values = [owasp] if isinstance(owasp, str) else list(owasp or [])
    for entry in owasp_values:
        text = str(entry)
        category = text.split(" - ", 1)[0].strip()
        references.append({"standard": "OWASP Top 10 2021", "id": category, "title": text})
    for key, standard in (("cwe", "CWE"), ("references", "reference")):
        raw = metadata.get(key)
        if key == "cwe":
            continue
        values = [raw] if isinstance(raw, str) else list(raw or [])
        for entry in values:
            references.append({"standard": standard, "id": "", "title": str(entry)})
    return references


def default_rule_pack_available() -> bool:
    return DEFAULT_RULE_PACK.exists()


def which_semgrep() -> str | None:
    return shutil.which("semgrep") or shutil.which("semgrep.exe")
