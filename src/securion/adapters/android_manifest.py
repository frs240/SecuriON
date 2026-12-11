"""Add the Android adapter contract to the registry, then verify against a real APK."""

from __future__ import annotations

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
    read_manifest,
    read_text_entry,
)
from securion.android.manifest import analyze_manifest, parse_manifest_bytes
from securion.models import Evidence, EvidenceKind, Finding, ToolRunStatus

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
