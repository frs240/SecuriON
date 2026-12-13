"""MobSF adapter: static analysis through a local MobSF REST API.

Design constraints, all from the blueprint:

- **Local server only.** The base URL is validated to be a loopback or private
  address. An APK is never sent to a remote MobSF instance without explicit consent,
  because an APK can contain the customer's own code (ADR-004, ADR-026).
- **Availability is a health check, not a scan.** ``check_availability`` calls
  ``/api/v1/scans`` and treats a 401 as "reachable but the key is wrong", which is a
  different report from "not running".
- **The adapter does not become the engine.** Findings come from MobSF's JSON report.
  SecuriON normalizes them and keeps the raw report; it never fabricates a finding
  when MobSF is absent.
- **Upload once, then poll the report.** MobSF analyses asynchronously, so the adapter
  uploads, then requests the report for the returned hash with a bounded wait.

MobSF's own startup downloads JADX from GitHub on first run. That is MobSF's
behaviour, not SecuriON's: SecuriON never downloads a third-party executable itself
(AGENTS.md). `doctor` reports the situation instead of hiding it.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterConfigError,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.models import (
    Confidence,
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
    ToolRunStatus,
    ValidationStatus,
)

ADAPTER_ID = "mobsf"
ADAPTER_VERSION = "1.0.0"

DEFAULT_BASE_URL = "http://127.0.0.1:8000"

#: MobSF severity label -> SecuriON severity. MobSF uses its own vocabulary.
_SEVERITY_MAP: dict[str, Severity] = {
    "high": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "info": Severity.INFORMATIONAL,
    "informational": Severity.INFORMATIONAL,
    "secure": Severity.INFORMATIONAL,
    "good": Severity.INFORMATIONAL,
}

#: MobSF section -> SecuriON category.
_SECTION_CATEGORY: dict[str, str] = {
    "manifest_analysis": "android_configuration",
    "code_analysis": "sast",
    "permissions": "permissions",
    "certificate_analysis": "android_configuration",
    "network_security": "android_network",
    "secrets": "secrets",
    "apkid": "android_configuration",
    "binary_analysis": "binary",
}

#: Hosts SecuriON will send an APK to without a separate opt-in.
_LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "0.0.0.0"})


class MobsfError(RuntimeError):
    """The MobSF API could not be used."""


@dataclass
class MobsfRequest:
    """An APK to analyze through a local MobSF instance."""

    path: Path
    base_url: str = DEFAULT_BASE_URL
    api_key: str = ""
    raw_dir: Path | None = None
    timeout: float = 30.0
    #: How long to wait for MobSF to finish analysing after the upload.
    analysis_timeout: float = 600.0
    poll_interval: float = 3.0
    #: Must be true to send an APK to a host that is not loopback or private.
    allow_remote: bool = False


class MobsfAdapter(Adapter):
    """Talks to a local MobSF REST API and normalizes its report."""

    def __init__(self, *, base_url: str = DEFAULT_BASE_URL, api_key: str = "") -> None:
        super().__init__()
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="MobSF (Mobile Security Framework)",
            version=ADAPTER_VERSION,
            capabilities=frozenset(
                {AdapterCapability.MOBILE_STATIC, AdapterCapability.ANDROID_MANIFEST}
            ),
            target_types=frozenset({"android_apk"}),
            # The APK is sent over HTTP to the MobSF instance. Loopback by default,
            # but it is still network activity, so it is declared.
            requires_network=True,
            active=False,
            executable_names=(),
            execution_timeout_seconds=900.0,
            notes=(
                "Requires a running MobSF REST server. Local (loopback) by default; "
                "sending an APK to any other host needs --allow-remote-mobsf. MobSF "
                "downloads JADX itself on first run; SecuriON never fetches it."
            ),
        )

    # -- availability ------------------------------------------------------

    def check_availability(self) -> Availability:
        """Health-check the REST API. Does not analyse anything."""
        try:
            self._request("GET", "/api/v1/scans", timeout=5.0)
        except MobsfError as exc:
            message = str(exc)
            if "401" in message or "Unauthorized" in message:
                return Availability.unavailable(
                    f"MobSF is running at {self.base_url} but rejected the API key. "
                    "Set MOBSF_API_KEY for the server and pass the same value here."
                )
            return Availability.unavailable(f"MobSF not reachable at {self.base_url}: {exc}")
        return Availability.available(found_at=self.base_url, version=None)

    def ruleset_version(self) -> str:
        """MobSF's rules are internal to the server; record the endpoint."""
        return f"mobsf-server:{self.base_url}"

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        path = config.get("path")
        if path is not None and not Path(str(path)).is_file():
            problems.append(f"APK file does not exist: {path}")
        base_url = str(config.get("base_url") or self.base_url)
        if not _is_local(base_url) and not config.get("allow_remote"):
            problems.append(
                f"refusing to send an APK to {base_url}: it is not a loopback address. "
                "Pass allow_remote (and --allow-remote-mobsf) if you intend this."
            )
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request, self.base_url, self.api_key)

        if not request.path.is_file():
            return AdapterResult.not_run(f"APK not found: {request.path}")

        # Consent gate before anything leaves the machine (ADR-026).
        if not _is_local(request.base_url) and not request.allow_remote:
            return AdapterResult.not_run(
                f"Refusing to upload the APK to {request.base_url}: it is not a loopback "
                "address. Pass --allow-remote-mobsf to acknowledge that the application "
                "package will be sent to that host."
            )

        availability = self.check_availability()
        if not availability.is_available:
            return AdapterResult.not_run(availability.reason)

        try:
            upload = self._upload(request)
        except MobsfError as exc:
            return AdapterResult.error("MOBSF_UPLOAD_FAILED", str(exc))

        file_hash = str(upload.get("hash") or "")
        if not file_hash:
            return AdapterResult.error(
                "MOBSF_NO_HASH", f"MobSF accepted the upload without returning a hash: {upload}"
            )

        try:
            report = self._await_report(request, file_hash)
        except MobsfError as exc:
            return AdapterResult.error("MOBSF_SCAN_FAILED", str(exc))

        findings = self.parse(report)
        evidence = [_evidence(finding) for finding in findings]
        raw_artifacts = _persist(request, report, upload)
        score = report.get("appsec", {}).get("security_score")

        return AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=findings,
            evidence=evidence,
            raw_artifacts=raw_artifacts,
            message=(
                f"{len(findings)} finding(s) from MobSF"
                + (f"; MobSF security score {score}" if score is not None else "")
            ),
            command=["<mobsf-rest>", "POST /api/v1/upload", f"hash={file_hash}"],
        )

    def _upload(self, request: MobsfRequest) -> dict[str, Any]:
        boundary = "----SecuriONBoundary"
        payload = request.path.read_bytes()
        body = (
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{request.path.name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n"
            ).encode()
            + payload
            + f"\r\n--{boundary}--\r\n".encode()
        )

        response = self._request(
            "POST",
            "/api/v1/upload",
            body=body,
            content_type=f"multipart/form-data; boundary={boundary}",
            timeout=request.timeout,
        )
        if response.get("status") != "success" and "hash" not in response:
            raise MobsfError(f"MobSF rejected the upload: {response}")
        return response

    def _await_report(self, request: MobsfRequest, file_hash: str) -> dict[str, Any]:
        """Ask for the report, retrying while MobSF is still analysing.

        MobSF's upload endpoint returns as soon as the file is accepted; the analysis
        continues in the background. The wait is bounded so a stuck server becomes a
        reported failure rather than a hang.
        """
        deadline = time.monotonic() + request.analysis_timeout
        last_error = ""
        while time.monotonic() < deadline:
            try:
                report = self._request(
                    "POST",
                    "/api/v1/report_json",
                    form={"hash": file_hash},
                    timeout=request.timeout,
                )
            except MobsfError as exc:
                last_error = str(exc)
                time.sleep(request.poll_interval)
                continue
            if isinstance(report, dict) and report and "error" not in report:
                return report
            last_error = str(report.get("error") if isinstance(report, dict) else report)
            time.sleep(request.poll_interval)

        raise MobsfError(
            f"the report was not ready within {request.analysis_timeout}s"
            + (f" (last error: {last_error})" if last_error else "")
        )

    # -- HTTP ---------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        form: dict[str, str] | None = None,
        content_type: str | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Call the MobSF REST API. Never uploads anything but the request body."""
        url = f"{self.base_url}{path}"
        data = body
        headers = {"X-Mobsf-Api-Key": self.api_key, "Accept": "application/json"}
        if form is not None:
            boundary = "----SecuriONBoundary"
            parts = [
                f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'
                for key, value in form.items()
            ]
            data = ("".join(parts) + f"--{boundary}--\r\n").encode("utf-8")
            content_type = f"multipart/form-data; boundary={boundary}"
        if content_type:
            headers["Content-Type"] = content_type

        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(16 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            # The error body holds the API's own explanation, which is worth
            # keeping; the handle must be closed or Python warns about it later.
            try:
                detail = exc.read(2048).decode("utf-8", errors="replace").strip()
            except (OSError, ValueError):  # the body is best-effort
                detail = ""
            finally:
                exc.close()
            message = f"MobSF returned HTTP {exc.code} for {method} {path}"
            # A 404 from a plain HTTP server (or a reverse proxy) returns an HTML page.
            # That is diagnostic noise, not an explanation: keep the status line only.
            if detail and "<html" not in detail.lower():
                message = f"{message}: {detail[:200]}"
            raise MobsfError(message) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MobsfError(f"cannot reach MobSF at {self.base_url}: {exc}") from exc

        try:
            decoded = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise MobsfError(f"MobSF returned a non-JSON response for {path}: {exc}") from exc
        if not isinstance(decoded, dict):
            raise MobsfError(f"MobSF returned {type(decoded).__name__}, expected an object")
        return decoded

    # -- normalization -----------------------------------------------------

    def parse(self, payload: object) -> list[Finding]:
        """Normalize MobSF's report into SecuriON findings.

        The shapes below were taken from a real MobSF 4.7.1 report, not guessed:
        manifest findings are a *list* of dicts under ``manifest_findings``; the
        permission map is ``{permission: {status, info, description}}``; code
        findings are a *dict* keyed by rule name; and ``appsec`` groups findings
        by severity. Each section is walked defensively, because MobSF's report
        shape varies by version and a partial report is still worth reporting.
        """
        if not isinstance(payload, dict):
            raise AdapterConfigError("MobSF report must be a JSON object")
        if not payload:
            return []

        package = str(payload.get("package_name") or payload.get("packagename") or "")
        asset = package or str(payload.get("file_name") or "android_apk")

        findings: list[Finding] = []
        findings.extend(self._manifest_findings(payload, asset))
        findings.extend(self._code_findings(payload, asset))
        findings.extend(self._permission_findings(payload, asset))
        findings.extend(self._network_findings(payload, asset))
        findings.extend(self._secret_findings(payload, asset))
        findings.extend(self._appsec_findings(payload, asset))
        return findings

    def _manifest_findings(self, payload: dict[str, Any], asset: str) -> list[Finding]:
        """``manifest_analysis.manifest_findings`` is a list of rule dicts."""
        section = payload.get("manifest_analysis")
        if not isinstance(section, dict):
            return []
        entries = section.get("manifest_findings")
        if not isinstance(entries, list):
            return []
        out: list[Finding] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            rule = str(entry.get("rule") or entry.get("name") or "manifest-finding")
            out.append(
                _finding(
                    rule_id=f"mobsf.manifest.{rule}",
                    title=str(entry.get("title") or entry.get("name") or rule),
                    severity=_severity(entry.get("severity")),
                    detail=_clean(entry.get("description")),
                    recommendation=_clean(entry.get("recommendation")) or _default_recommendation(),
                    asset=asset,
                    location="AndroidManifest.xml",
                    line=None,
                    category="android_configuration",
                )
            )
        return out

    def _code_findings(self, payload: dict[str, Any], asset: str) -> list[Finding]:
        """``code_analysis.findings`` is a dict keyed by rule name."""
        section = payload.get("code_analysis")
        if not isinstance(section, dict):
            return []
        entries = section.get("findings")
        if not isinstance(entries, dict):
            return []
        out: list[Finding] = []
        for rule, entry in entries.items():
            if not isinstance(entry, dict):
                continue
            first_file, first_line = _first_code_location(entry.get("files"))
            out.append(
                _finding(
                    rule_id=f"mobsf.code.{rule}",
                    title=str(entry.get("title") or rule),
                    severity=_severity(entry.get("level") or entry.get("severity")),
                    detail=_clean(entry.get("description")) or _clean(entry.get("metadata")),
                    recommendation=_clean(entry.get("recommendation")) or _default_recommendation(),
                    asset=asset,
                    location=first_file,
                    line=first_line,
                    category="sast",
                    cwe=entry.get("cwe") if isinstance(entry.get("cwe"), str) else None,
                )
            )
        return out

    def _permission_findings(self, payload: dict[str, Any], asset: str) -> list[Finding]:
        """``permissions`` maps a permission name to its status and description.

        Only permissions MobSF marks ``dangerous`` are raised, and only as
        informational: a permission is not a vulnerability on its own.
        """
        section = payload.get("permissions")
        if not isinstance(section, dict):
            return []
        out: list[Finding] = []
        for name, meta in section.items():
            if not isinstance(meta, dict):
                continue
            status = str(meta.get("status") or "").lower()
            if status != "dangerous":
                continue
            out.append(
                _finding(
                    rule_id=f"mobsf.permission.{name}",
                    title=f"Application requests the dangerous permission {name}",
                    severity=Severity.INFORMATIONAL,
                    detail=(
                        f"MobSF classifies {name} as dangerous: "
                        f"{_clean(meta.get('info')) or 'it grants access to sensitive data'}. "
                        "Requesting a permission is not a vulnerability; confirm the "
                        "application needs it and that the user is told why."
                    ),
                    recommendation=(
                        "Confirm the access is necessary, is explained to the user, and is "
                        "collected only with a lawful basis."
                    ),
                    asset=asset,
                    location="AndroidManifest.xml",
                    line=None,
                    category="permissions",
                )
            )
        return out

    def _network_findings(self, payload: dict[str, Any], asset: str) -> list[Finding]:
        """``network_security.network_findings`` is a list of rule dicts."""
        section = payload.get("network_security")
        if not isinstance(section, dict):
            return []
        entries = section.get("network_findings")
        if not isinstance(entries, list):
            return []
        out: list[Finding] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            rule = str(entry.get("rule") or entry.get("name") or "network-finding")
            out.append(
                _finding(
                    rule_id=f"mobsf.network.{rule}",
                    title=str(entry.get("title") or rule),
                    severity=_severity(entry.get("severity")),
                    detail=_clean(entry.get("description")),
                    recommendation=_clean(entry.get("recommendation")) or _default_recommendation(),
                    asset=asset,
                    location=asset,
                    line=None,
                    category="android_network",
                )
            )
        return out

    def _secret_findings(self, payload: dict[str, Any], asset: str) -> list[Finding]:
        """``secrets`` is a list of matches. The matched value is never copied."""
        section = payload.get("secrets")
        if not isinstance(section, list):
            return []
        out: list[Finding] = []
        for entry in section:
            if not isinstance(entry, dict):
                continue
            out.append(
                _finding(
                    rule_id=f"mobsf.secret.{entry.get('rule', 'unknown')}",
                    title=str(entry.get("rule") or "Possible secret in the package"),
                    severity=Severity.HIGH,
                    detail=(
                        "MobSF found a value in the package that matches a credential "
                        "pattern. The value itself is not reproduced here."
                    ),
                    recommendation=_default_recommendation(),
                    asset=asset,
                    location=_location(entry.get("file")),
                    line=_int_or_none(entry.get("line_number") or entry.get("line")),
                    category="secrets",
                    sensitive=True,
                )
            )
        return out

    def _appsec_findings(self, payload: dict[str, Any], asset: str) -> list[Finding]:
        """``appsec`` groups findings by severity: high, warning, info, hotspot.

        These are MobSF's summary of the whole application, so they overlap with
        the per-section findings above. They are included because they cover
        sections SecuriON does not read (certificate analysis, trackers), and
        the rule id records the section so an operator can tell them apart.
        """
        section = payload.get("appsec")
        if not isinstance(section, dict):
            return []
        out: list[Finding] = []
        for severity_name in ("high", "warning", "info", "hotspot", "secure"):
            entries = section.get(severity_name)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                rule_section = str(entry.get("section") or "appsec")
                title = str(entry.get("title") or "MobSF finding")
                out.append(
                    _finding(
                        rule_id=f"mobsf.appsec.{rule_section}.{_slug(title)}",
                        title=title,
                        severity=(
                            Severity.INFORMATIONAL
                            if severity_name in {"info", "secure"}
                            else _severity(severity_name)
                        ),
                        detail=_clean(entry.get("description")),
                        recommendation=_default_recommendation(),
                        asset=asset,
                        location=("AndroidManifest.xml" if rule_section == "manifest" else asset),
                        line=None,
                        category=_SECTION_CATEGORY.get(rule_section, "android_configuration"),
                    )
                )
        return out


# -- helpers -----------------------------------------------------------------


def _is_local(base_url: str) -> bool:
    """True for a loopback host, which is the only default SecuriON will upload to."""
    host = (urlsplit(base_url).hostname or "").lower()
    return host in _LOCAL_HOSTS


def _from_issue_list(issues: Any, asset: str, section: str) -> list[Finding]:
    """Normalize MobSF's `{issue: {severity, description}}` mapping shape."""
    if not isinstance(issues, dict):
        return []
    out: list[Finding] = []
    for name, entry in issues.items():
        meta = entry if isinstance(entry, dict) else {}
        out.append(
            _finding(
                rule_id=f"mobsf.{section}.{name}",
                title=str(meta.get("title") or name).replace("_", " "),
                severity=_severity(meta.get("severity") or meta.get("level")),
                detail=_clean(meta.get("description")) or f"MobSF reported {name}.",
                recommendation=_clean(meta.get("recommendation")) or _default_recommendation(),
                asset=asset,
                location="AndroidManifest.xml" if section == "manifest_analysis" else asset,
                line=None,
                category=_SECTION_CATEGORY.get(section, "android_configuration"),
            )
        )
    return out


def _finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    detail: str,
    recommendation: str,
    asset: str,
    location: str | None,
    line: int | None,
    category: str,
    cwe: str | None = None,
    sensitive: bool = False,
) -> Finding:
    from securion.models import CodeLocation

    code_location = None
    if location:
        try:
            code_location = CodeLocation(
                file_path=location.replace("\\", "/").lstrip("/") or "unknown",
                start_line=line,
            )
        except ValueError:
            code_location = None

    finding = Finding(
        title=title,
        description=detail,
        impact=detail,
        recommendation=recommendation,
        category=category,
        sub_category=rule_id.rsplit(".", 1)[-1],
        asset_id=asset,
        location=location,
        code_location=code_location,
        severity=severity,
        confidence=Confidence.MEDIUM if not sensitive else Confidence.HIGH,
        # MobSF's static match is a signal; the wording it uses is its own judgement.
        validation_status=ValidationStatus.POTENTIAL,
        source_adapter=ADAPTER_ID,
        source_rule_id=rule_id,
        source_tool_version=ADAPTER_VERSION,
        cwe_ids=[cwe] if cwe else [],
    )
    return finding


def _severity(value: Any) -> Severity:
    return _SEVERITY_MAP.get(str(value or "").strip().lower(), Severity.UNKNOWN)


def _clean(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())


def _location(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _default_recommendation() -> str:
    return (
        "Review the finding in the MobSF report and confirm whether the affected code "
        "path is reachable; then fix or document it."
    )


def _evidence(finding: Finding) -> Evidence:
    return Evidence(
        kind=EvidenceKind.TOOL_EXCERPT,
        finding_id=finding.finding_id,
        summary=f"{finding.source_rule_id} reported by MobSF",
        sensitive=finding.category == "secrets",
    )


def _persist(
    request: MobsfRequest, report: dict[str, Any], upload: dict[str, Any]
) -> dict[str, Path]:
    """Keep MobSF's own report next to the SecuriON report, for traceability."""
    if request.raw_dir is None:
        return {}
    request.raw_dir.mkdir(parents=True, exist_ok=True)
    path = request.raw_dir / "mobsf-report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return {"json": path}


def _coerce_request(request: object, base_url: str, api_key: str) -> MobsfRequest:
    if isinstance(request, MobsfRequest):
        return request
    if isinstance(request, (str, Path)):
        return MobsfRequest(path=Path(request), base_url=base_url, api_key=api_key)
    if isinstance(request, dict):
        target = request.get("path")
        if target is None:
            return MobsfRequest(path=Path("__missing__"))
        return MobsfRequest(
            path=Path(str(target)),
            base_url=str(request.get("base_url") or base_url),
            api_key=str(request.get("api_key") or api_key),
            raw_dir=Path(str(request["raw_dir"])) if request.get("raw_dir") else None,
            timeout=float(str(request.get("timeout", 30.0))),
            analysis_timeout=float(str(request.get("analysis_timeout", 600.0))),
            poll_interval=float(str(request.get("poll_interval", 3.0))),
            allow_remote=bool(request.get("allow_remote", False)),
        )
    raise TypeError("MobsfAdapter.execute expects a MobsfRequest or a mapping")


def _first_code_location(files: Any) -> tuple[str | None, int | None]:
    """MobSF gives a dict of {file: {line: [...]}}. Take the first entry, if any."""
    if not isinstance(files, dict) or not files:
        return None, None
    name, meta = next(iter(files.items()))
    first_file = str(name) if name else None
    first_line: int | None = None
    if isinstance(meta, dict):
        lines = meta.get("line") or meta.get("lines") or []
        if isinstance(lines, list) and lines:
            try:
                first_line = int(lines[0])
            except (TypeError, ValueError):
                first_line = None
        elif isinstance(lines, int):
            first_line = lines
    return first_file, first_line


def _slug(text: str) -> str:
    """Turn a free-text title into a stable, URL-safe rule suffix."""
    lowered = "".join(ch.lower() if ch.isalnum() else "-" for ch in text)
    return "-".join(part for part in lowered.split("-") if part)[:60] or "finding"


__all__ = [
    "ADAPTER_ID",
    "ADAPTER_VERSION",
    "DEFAULT_BASE_URL",
    "MobsfAdapter",
    "MobsfError",
    "MobsfRequest",
]
