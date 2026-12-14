"""Add the Android adapter contract to the registry, then verify against a real APK."""

from __future__ import annotations

import zipfile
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
from securion.android.apk import (
    ApkArchiveError,
    list_entries,
    open_apk,
    read_entry,
    read_manifest,
    read_text_entry,
)
from securion.android.manifest import analyze_manifest, parse_manifest_bytes
from securion.android.network_config import (
    NetworkConfigError,
    analyse_network_config,
    parse_network_config,
)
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

ADAPTER_ID = "securion-android-manifest"
ADAPTER_VERSION = "1.0.0"

#: Entries worth reading as text for a secret sweep: build config and packaged
#: resources. Kept narrow on purpose — walking every asset in a large APK would be
#: slow and would mostly read binary payloads.
_TEXT_ENTRY_SUFFIXES = (
    ".xml",
    ".json",
    ".properties",
    ".cfg",
    ".txt",
    ".gradle",
    ".pro",
    ".yml",
    ".yaml",
)


@dataclass
class ApkRequest:
    """One APK to analyze. A local file only: this adapter never uploads anything."""

    path: Path
    raw_dir: Path | None = None
    include_secrets: bool = True
    max_entry_bytes: int = 2 * 1024 * 1024


class AndroidManifestAdapter(Adapter):
    """Static analysis of an APK: manifest configuration and packaged text.

    Built in rather than delegating to MobSF so that a manifest review works offline,
    on Windows, with no Java and no server. MobSF adds dynamic and deeper static
    coverage; it is a separate adapter, not a replacement for this one.
    """

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="SecuriON Android manifest analysis",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.ANDROID_MANIFEST, AdapterCapability.SECRETS}),
            target_types=frozenset({"android_apk"}),
            requires_network=False,
            active=False,
            executable_names=(),
            execution_timeout_seconds=180.0,
            notes=(
                "Reads the compiled AndroidManifest.xml and packaged text from a local "
                "APK. No upload, no decompilation, no code execution."
            ),
        )

    def check_availability(self) -> Availability:
        return Availability.available(found_at="built-in", version=ADAPTER_VERSION)

    def ruleset_version(self) -> str:
        return f"builtin:{ADAPTER_VERSION}"

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        path = config.get("path")
        if path is not None and not Path(str(path)).is_file():
            problems.append(f"APK file does not exist: {path}")
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request)
        if not request.path.is_file():
            return AdapterResult.not_run(f"APK not found: {request.path}")
        if request.path.suffix.lower() != ".apk":
            return AdapterResult.not_run(
                f"not an .apk file: {request.path.name}. An AAB must be converted first."
            )

        try:
            archive = open_apk(request.path)
        except ApkArchiveError as exc:
            return AdapterResult.error("APK_UNUSABLE", f"cannot read the APK: {exc}")

        try:
            entries = list_entries(archive)
            try:
                manifest_bytes = read_manifest(archive)
            except ApkArchiveError as exc:
                return AdapterResult.error("APK_NO_MANIFEST", str(exc))

            manifest = parse_manifest_bytes(manifest_bytes)
            findings = analyze_manifest(manifest)
            findings.extend(_analyze_network_config(archive, manifest, entries))
            evidence = [
                Evidence(
                    kind=EvidenceKind.MANIFEST_VALUE,
                    finding_id=finding.finding_id,
                    summary=(
                        f"{finding.source_rule_id} in AndroidManifest.xml"
                        f" (package {manifest.package or 'unknown'})"
                    ),
                    sensitive=False,
                )
                for finding in findings
            ]

            secret_findings, secret_evidence = (
                _scan_packaged_text(archive, entries, request)
                if request.include_secrets
                else ([], [])
            )
            findings.extend(secret_findings)
            evidence.extend(secret_evidence)

            raw_artifacts = _persist_summary(request, manifest, entries, findings)
        finally:
            archive.close()

        return AdapterResult(
            status=ToolRunStatus.SUCCESS,
            findings=findings,
            evidence=evidence,
            raw_artifacts=raw_artifacts,
            message=(
                f"{len(findings)} finding(s); package {manifest.package or 'unknown'}, "
                f"targetSdk {manifest.target_sdk if manifest.target_sdk is not None else 'unset'}"
            ),
            command=["<builtin:securion.android-manifest>", str(request.path.name)],
        )

    def parse(self, payload: object) -> list[Finding]:
        if isinstance(payload, dict):
            if "findings" in payload:
                return list(payload["findings"])
            return self.execute(payload).findings
        if isinstance(payload, (ApkRequest, Path, str)):
            return self.execute(payload).findings
        raise TypeError("AndroidManifestAdapter.parse expects a request, a path, or a result")


#: Where a network security config may live inside an APK. The attribute names one path,
#: but a build may package the same file under either prefix.
_NETWORK_CONFIG_PREFIXES = ("res/xml/", "")


def _analyze_network_config(
    archive: zipfile.ZipFile, manifest: Any, entries: list[str]
) -> list[Finding]:
    """Read the config the manifest points at and report what it permits (MOB-D).

    The manifest attribute is a resource reference such as `@xml/network_security_config`.
    The file itself is what decides the policy: a manifest with
    `usesCleartextTraffic="false"` whose config turns cleartext back on has permitted it.
    Reading only the manifest is how that was missed.
    """
    reference = manifest.network_security_config
    if not reference:
        return []

    name = reference.rsplit("/", 1)[-1]
    candidate = next(
        (
            f"{prefix}{name}.xml"
            for prefix in _NETWORK_CONFIG_PREFIXES
            if f"{prefix}{name}.xml" in entries
        ),
        None,
    )
    if candidate is None:
        return [
            _network_finding(
                rule_id="android.network-config-missing",
                title="Manifest names a network security config the APK does not contain",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                detail=(
                    f"AndroidManifest.xml sets android:networkSecurityConfig={reference!r}, "
                    f"but no {name}.xml is packaged in the APK. The platform therefore "
                    f"applies its defaults, not the policy the manifest appears to declare."
                ),
                recommendation=(
                    "Confirm the config is packaged in the release build, and that its "
                    "resource name matches the manifest reference."
                ),
                file_path=f"res/xml/{name}.xml",
            )
        ]

    try:
        raw = read_entry(archive, candidate)
        parsed = parse_network_config(raw)
    except NetworkConfigError as exc:
        return [
            _network_finding(
                rule_id="android.network-config-malformed",
                title="Network security config could not be parsed",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                detail=(
                    f"{candidate} is present but unreadable: {exc}. What the app actually "
                    f"enforces is therefore unknown from this artifact."
                ),
                recommendation=(
                    "Check the file is valid network-security-config XML; an unparseable "
                    "config is not the policy the manifest seems to declare."
                ),
                file_path=candidate,
            )
        ]

    return [
        outcome.to_finding(
            asset_id=f"{manifest.package or 'app'}!{candidate}",
            file_path=candidate,
        )
        for outcome in analyse_network_config(parsed)
    ]


def _network_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    detail: str,
    recommendation: str,
    file_path: str,
) -> Finding:
    return Finding(
        title=title,
        description=detail,
        recommendation=recommendation,
        category="network",
        sub_category="network_security_config",
        asset_id=file_path,
        location=file_path,
        code_location=CodeLocation(file_path=file_path, start_line=1),
        severity=severity,
        confidence=confidence,
        validation_status=ValidationStatus.POTENTIAL,
        source_adapter=ADAPTER_ID,
        source_rule_id=rule_id,
        cwe_ids=["CWE-319"],
    )


def _scan_packaged_text(
    archive: Any, entries: list[str], request: ApkRequest
) -> tuple[list[Finding], list[Evidence]]:
    """Run the built-in secret scanner over packaged text entries.

    Reuses the Phase 2 scanner through its public ``scan_text``, so the guarantee is
    identical: the matched value never reaches a finding, an evidence record or an
    artifact.
    """
    from securion.adapters.secrets import SecretsAdapter, relocate_finding

    scanner = SecretsAdapter()
    findings: list[Finding] = []
    evidence: list[Evidence] = []

    for name in entries:
        if name.endswith("/") or not name.lower().endswith(_TEXT_ENTRY_SUFFIXES):
            continue
        try:
            text = read_text_entry(archive, name, max_bytes=request.max_entry_bytes)
        except ApkArchiveError:
            continue
        for finding, record in scanner.scan_text(name, text):
            findings.append(relocate_finding(finding, request.path.name))
            evidence.append(record)
    return findings, evidence


def _persist_summary(
    request: ApkRequest, manifest: Any, entries: list[str], findings: list[Finding]
) -> dict[str, Path]:
    """Record the manifest summary, not the APK or its contents."""
    if request.raw_dir is None:
        return {}
    import json

    request.raw_dir.mkdir(parents=True, exist_ok=True)
    path = request.raw_dir / "android-manifest.json"
    path.write_text(
        json.dumps(
            {
                "apk": request.path.name,
                "package": manifest.package,
                "version_name": manifest.version_name,
                "min_sdk": manifest.min_sdk,
                "target_sdk": manifest.target_sdk,
                "permissions": manifest.permissions,
                "components": [
                    {
                        "kind": c.kind,
                        "name": c.name,
                        "exported": c.effectively_exported,
                        "permission": c.permission,
                    }
                    for c in manifest.components
                ],
                "entry_count": len(entries),
                "findings": [
                    {
                        "rule_id": f.source_rule_id,
                        "severity": f.severity.value,
                        "title": f.title,
                    }
                    for f in findings
                ],
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return {"json": path}


def _coerce_request(request: object) -> ApkRequest:
    if isinstance(request, ApkRequest):
        return request
    if isinstance(request, (str, Path)):
        return ApkRequest(path=Path(request))
    if isinstance(request, dict):
        target = request.get("path")
        if target is None:
            return ApkRequest(path=Path("__missing__"))
        return ApkRequest(
            path=Path(str(target)),
            raw_dir=Path(str(request["raw_dir"])) if request.get("raw_dir") else None,
            include_secrets=bool(request.get("include_secrets", True)),
            max_entry_bytes=int(str(request.get("max_entry_bytes", 2 * 1024 * 1024))),
        )
    raise TypeError("AndroidManifestAdapter.execute expects an ApkRequest or a mapping")


__all__ = [
    "ADAPTER_ID",
    "ADAPTER_VERSION",
    "AndroidManifestAdapter",
    "ApkRequest",
]
