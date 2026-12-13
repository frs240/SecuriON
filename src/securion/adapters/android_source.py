"""Android source analysis adapter.

Wraps Semgrep with SecuriON's Java/Kotlin pack. Kept separate from the Python SAST
adapter because the rule pack and the applicability differ: an Android tree has
`AndroidManifest.xml`, Gradle files and Kotlin, and running the Python pack over it
would waste time and produce nothing.

The manifest itself is *not* analysed here. `securion-android-manifest` reads the
compiled manifest from an APK and resolves the effective `exported` state; two engines
reporting the same manifest issue would double-count it.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.adapters.semgrep import SemgrepAdapter
from securion.models import Finding, ToolRunStatus

ADAPTER_ID = "securion-android-source"
ADAPTER_VERSION = "1.0.0"

DEFAULT_RULE_PACK = Path(resources.files("securion.rules") / "android" / "security.yaml")

#: Files that make a directory recognisably an Android project.
_ANDROID_MARKERS = (
    "AndroidManifest.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
)


@dataclass
class AndroidSourceRequest:
    """A local Android project. Never remote, never executed."""

    path: Path
    rules: Path | None = None
    raw_dir: Path | None = None
    timeout: float = 300.0


class AndroidSourceAdapter(Adapter):
    """Runs the Java/Kotlin rule pack over an Android source tree."""

    def __init__(
        self, *, semgrep: SemgrepAdapter | None = None, rule_pack: Path | None = None
    ) -> None:
        super().__init__()
        self._rule_pack = rule_pack or DEFAULT_RULE_PACK
        self._semgrep = semgrep or SemgrepAdapter(rule_pack=self._rule_pack)

    @staticmethod
    def describe() -> AdapterDescriptor:
        return AdapterDescriptor(
            adapter_id=ADAPTER_ID,
            display_name="SecuriON Android source rules",
            version=ADAPTER_VERSION,
            capabilities=frozenset({AdapterCapability.SAST}),
            target_types=frozenset({"android_source"}),
            requires_network=False,
            active=False,
            executable_names=("semgrep", "semgrep.exe", "pysemgrep"),
            execution_timeout_seconds=300.0,
            notes=(
                "Java and Kotlin rules for Android source. Manifest configuration is "
                "covered by the APK adapter, not here."
            ),
        )

    def check_availability(self) -> Availability:
        """Available when Semgrep is, and when the Android pack is present."""
        if not self._rule_pack.exists():
            return Availability.unavailable(f"rule pack missing: {self._rule_pack}")
        return self._semgrep.check_availability()

    def ruleset_version(self) -> str:
        return self._semgrep.ruleset_version()

    # -- helpers -----------------------------------------------------------

    def is_android_project(self, path: Path) -> bool:
        """True when the tree looks like an Android project.

        Used to warn rather than to refuse: an operator may point at a module
        directory, and refusing would be worse than scanning it.
        """
        if not path.is_dir():
            return False
        for marker in _ANDROID_MARKERS:
            if (path / marker).exists():
                return True
        return any(path.rglob("*.gradle")) or any(path.rglob("*.gradle.kts"))

    def validate_config(self, config: dict[str, Any]) -> list[str]:
        problems: list[str] = []
        path = config.get("path")
        if path is not None and not Path(str(path)).is_dir():
            problems.append(f"target path is not a directory: {path}")
        return problems

    # -- execution ---------------------------------------------------------

    def execute(self, request: object) -> AdapterResult:
        request = _coerce_request(request, self._rule_pack)
        if not request.path.exists() or not request.path.is_dir():
            return AdapterResult.not_run(f"source path is not a directory: {request.path}")

        rules = request.rules or self._rule_pack
        if not rules.exists():
            return AdapterResult.not_run(f"Android rule pack not found: {rules}")

        availability = self.check_availability()
        if not availability.is_available:
            return AdapterResult.not_run(
                f"Android source analysis unavailable: {availability.reason}"
            )

        outcome = self._semgrep.execute(
            {
                "path": request.path,
                "rules": rules,
                "raw_dir": request.raw_dir,
                "timeout": request.timeout,
            }
        )

        if outcome.status is not ToolRunStatus.SUCCESS:
            return outcome

        findings = [_retag(finding) for finding in outcome.findings]
        message = f"{len(findings)} Android source finding(s)"
        if not self.is_android_project(request.path):
            message += "; note: the path has no Android project markers"

        return AdapterResult(
            status=outcome.status,
            findings=findings,
            evidence=outcome.evidence,
            raw_artifacts=outcome.raw_artifacts,
            message=message,
            stderr_excerpt=outcome.stderr_excerpt,
            command=outcome.command,
            skipped_files=outcome.skipped_files,
            skipped_reasons=outcome.skipped_reasons,
        )

    def parse(self, payload: object) -> list[Finding]:
        if isinstance(payload, dict) and "results" in payload:
            return [_retag(f) for f in self._semgrep.parse(payload)]
        if isinstance(payload, dict) and "findings" in payload:
            return list(payload["findings"])
        raise TypeError("AndroidSourceAdapter.parse expects Semgrep output or a result mapping")


def _retag(finding: Finding) -> Finding:
    """Attribute the finding to this adapter while keeping the rule id.

    Semgrep's rule id already says which rule fired, so it is preserved; only the
    adapter name changes, because a report should name the capability that produced
    the finding.
    """
    return finding.model_copy(update={"source_adapter": ADAPTER_ID})


def _coerce_request(request: object, default_rules: Path) -> AndroidSourceRequest:
    if isinstance(request, AndroidSourceRequest):
        return request
    if isinstance(request, (str, Path)):
        return AndroidSourceRequest(path=Path(request))
    if isinstance(request, dict):
        target = request.get("path")
        if target is None:
            return AndroidSourceRequest(path=Path("__missing__"))
        return AndroidSourceRequest(
            path=Path(str(target)),
            rules=Path(str(request["rules"])) if request.get("rules") else default_rules,
            raw_dir=Path(str(request["raw_dir"])) if request.get("raw_dir") else None,
            timeout=float(str(request.get("timeout", 300.0))),
        )
    raise TypeError("AndroidSourceAdapter.execute expects an AndroidSourceRequest or a mapping")


__all__ = [
    "ADAPTER_ID",
    "ADAPTER_VERSION",
    "DEFAULT_RULE_PACK",
    "AndroidSourceAdapter",
    "AndroidSourceRequest",
]
