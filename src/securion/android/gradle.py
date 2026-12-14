"""Gradle dependency inventory and supply-chain checks (V2 MOB-I).

A build file states facts that a static reader can act on, and several are real
supply-chain problems: a dynamic version, a `SNAPSHOT`, a cleartext repository, or a
repository that no longer exists.

The parser is a line-oriented reader for the notations Gradle actually uses — the Groovy
DSL, the Kotlin DSL and a `.toml` version catalog. It is not a Groovy or Kotlin parser,
and it says so: a dependency expressed through a variable it cannot resolve is counted
in the inventory without a version rather than being guessed at.

What this module does **not** do is match a version against a vulnerability list. That
needs an advisory lookup, which needs consent, and a bundled list would be stale the day
it shipped. The inventory is what such a lookup would consume.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from securion.models import CodeLocation, Confidence, Finding, Severity, ValidationStatus

#: Configurations a dependency line may use.
_CONFIGURATIONS = (
    "implementation",
    "api",
    "compileOnly",
    "runtimeOnly",
    "testImplementation",
    "testRuntimeOnly",
    "androidTestImplementation",
    "androidTestRuntimeOnly",
    "debugImplementation",
    "releaseImplementation",
    "kapt",
    "annotationProcessor",
    "classpath",
)

#: Registries that were shut down. jcenter stopped serving new artifacts in 2021.
#: Matched as a repository *call* (`jcenter()`), never as the word "repositories", so a
#: line like `repositories { jcenter() }` still counts.
_UNMAINTAINED_REPOSITORIES = (
    ("jcenter()", "jcenter() was shut down in 2021 and no longer receives updates"),
    ("jcenter {", "jcenter was shut down in 2021 and no longer receives updates"),
    ("bintray", "bintray was shut down alongside jcenter"),
)

#: A version that resolves to whatever the repository has at build time.
_DYNAMIC_VERSION = re.compile(
    r"^(\+|\d+\.\+|\d+\.\d+\+|latest\.(release|integration))$", re.IGNORECASE
)

#: A dependency line in either DSL, with the coordinate and the version.
_DEPENDENCY = re.compile(
    r"(?P<configuration>" + "|".join(_CONFIGURATIONS) + r")\s*[\(\s]\s*"
    r"['\"](?P<group>[^:'\"]+):(?P<name>[^:'\"]+)(?::(?P<version>[^'\"]*))?['\"]",
)

#: A Kotlin DSL dependency written as `implementation(libs.foo)` with the version in a catalog.
_CATALOG_REFERENCE = re.compile(
    r"(?P<configuration>" + "|".join(_CONFIGURATIONS) + r")\s*\(\s*libs\.(?P<alias>[\w.]+)\s*\)"
)

#: `maven { url "http://..." }` or `maven("http://...")`, plus a bare http URL in a repository block.
_CLEARTEXT_REPOSITORY = re.compile(
    r"""url\s*[\(=]?\s*['"](http://[^'"]+)['"]|maven\s*\(\s*['"](http://[^'"]+)['"]"""
)

_TOML_LIBRARY = re.compile(r"^(?P<alias>[\w-]+)\s*=\s*\{(?P<body>[^}]*)\}\s*$", re.MULTILINE)
_TOML_VERSION = re.compile(
    r"^(?P<alias>[\w-]+)\s*=\s*[\"'](?P<version>[^\"']+)[\"']\s*$", re.MULTILINE
)


class GradleParseError(ValueError):
    """The build file could not be read as a Gradle file."""


@dataclass(frozen=True)
class Dependency:
    """One declared dependency."""

    group: str
    name: str
    version: str | None
    configuration: str

    @property
    def coordinate(self) -> str:
        return f"{self.group}:{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "coordinate": self.coordinate,
            "version": self.version,
            "configuration": self.configuration,
        }


@dataclass(frozen=True)
class DependencyFinding:
    """A supply-chain observation about the build file."""

    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    detail: str
    recommendation: str
    line: int | None = None

    def to_finding(self, *, asset_id: str, file_path: str) -> Finding:
        return Finding(
            title=self.title,
            description=self.detail,
            recommendation=self.recommendation,
            category=self.category,
            sub_category="dependency",
            asset_id=asset_id,
            location=file_path,
            code_location=CodeLocation(
                file_path=file_path,
                start_line=self.line if self.line is not None else 1,
            ),
            severity=self.severity,
            confidence=self.confidence,
            validation_status=ValidationStatus.POTENTIAL,
            source_adapter="securion-android-manifest",
            source_rule_id=self.rule_id,
        )


@dataclass
class DependencyInventory:
    """Everything the build files declared, plus what is wrong with the declaration."""

    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[DependencyFinding] = field(default_factory=list)
    repositories: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dependency_count": len(self.dependencies),
            "dependencies": [dep.to_dict() for dep in self.dependencies],
            "repositories": list(self.repositories),
            "findings": [
                {
                    "rule_id": finding.rule_id,
                    "severity": finding.severity.value,
                    "detail": finding.detail,
                    "line": finding.line,
                }
                for finding in self.findings
            ],
        }


def parse_gradle_dependencies(text: str, *, filename: str = "build.gradle") -> DependencyInventory:
    """Read dependencies and repositories out of a Gradle file or version catalog."""
    if filename.endswith(".toml"):
        return _parse_version_catalog(text)

    inventory = DependencyInventory()
    catalog_aliases: list[tuple[str, str, int]] = []

    for number, line in enumerate(text.splitlines(), start=1):
        dependency = _DEPENDENCY.search(line)
        if dependency is not None:
            inventory.dependencies.append(
                Dependency(
                    group=dependency.group("group"),
                    name=dependency.group("name"),
                    version=(dependency.group("version") or "").strip() or None,
                    configuration=dependency.group("configuration"),
                )
            )
            _check_version(inventory, inventory.dependencies[-1], number)

        reference = _CATALOG_REFERENCE.search(line)
        if reference is not None:
            catalog_aliases.append(
                (reference.group("configuration"), reference.group("alias"), number)
            )

        insecure = _CLEARTEXT_REPOSITORY.search(line)
        if insecure is not None:
            url = insecure.group(1) or insecure.group(2)
            inventory.repositories.append(url)
            inventory.findings.append(
                DependencyFinding(
                    rule_id="android.gradle-insecure-repository",
                    title="Dependency repository is reached over plain HTTP",
                    category="dependency",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    detail=(
                        f"A repository is configured at {url} over plain HTTP. Anyone on the "
                        f"path between the build machine and that host can serve a different "
                        f"artifact than the one published, and Gradle will use it."
                    ),
                    recommendation=(
                        "Use https:// for every repository, and prefer the project's own "
                        "verified mirror if the internal host has no certificate."
                    ),
                    line=number,
                )
            )

        lowered = re.sub(r"\s+", " ", line.strip().lower())
        for name, reason in _UNMAINTAINED_REPOSITORIES:
            if name in lowered:
                inventory.repositories.append(name)
                inventory.findings.append(
                    DependencyFinding(
                        rule_id="android.gradle-unmaintained-repository",
                        title="Dependency repository no longer serves updates",
                        category="dependency",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        detail=(
                            f"{reason}. A build that still resolves through it either fails "
                            f"or uses a frozen copy."
                        ),
                        recommendation="Remove the repository and migrate its artifacts.",
                        line=number,
                    )
                )
                break

    # A catalog reference names a dependency whose version lives elsewhere. Record it
    # without a version rather than guessing: an unresolved version is not a version.
    for configuration, alias, _number in catalog_aliases:
        if any(dep.coordinate.endswith(alias) for dep in inventory.dependencies):
            continue
        inventory.dependencies.append(
            Dependency(group="catalog", name=alias, version=None, configuration=configuration)
        )

    inventory.dependencies = _dedupe(inventory.dependencies)
    return inventory


def _parse_version_catalog(text: str) -> DependencyInventory:
    """Read a `libs.versions.toml` catalog."""
    inventory = DependencyInventory()
    versions = {
        match.group("alias"): match.group("version") for match in _TOML_VERSION.finditer(text)
    }

    for match in _TOML_LIBRARY.finditer(text):
        body = match.group("body")
        module = _toml_value(body, "module")
        group = _toml_value(body, "group")
        name = _toml_value(body, "name")
        version_ref = _toml_value(body, "version.ref")
        literal_version = _toml_value(body, "version")

        if module and ":" in module:
            group, _, name = module.partition(":")
        if not name:
            continue
        resolved = literal_version or (versions.get(version_ref) if version_ref else None)
        dependency = Dependency(
            group=group or "",
            name=name,
            version=resolved,
            configuration="catalog",
        )
        inventory.dependencies.append(dependency)
        _check_version(inventory, dependency, None)

    return inventory


def _toml_value(body: str, key: str) -> str | None:
    match = re.search(rf"{re.escape(key)}\s*=\s*[\"']([^\"']+)[\"']", body)
    return match.group(1) if match else None


def _check_version(
    inventory: DependencyInventory, dependency: Dependency, line: int | None
) -> None:
    version = dependency.version
    if not version:
        return
    if _DYNAMIC_VERSION.match(version):
        inventory.findings.append(
            DependencyFinding(
                rule_id="android.gradle-dynamic-version",
                title="Dependency version is resolved at build time",
                category="dependency",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                detail=(
                    f"{dependency.coordinate} declares version {version!r}, which resolves to "
                    f"whatever the repository holds when the build runs. The same source "
                    f"produces different artifacts on different days, and a compromised "
                    f"release enters without any change to this repository."
                ),
                recommendation=(
                    "Pin an exact version, and let a dependency-update tool raise it in a "
                    "reviewable change."
                ),
                line=line,
            )
        )
    elif "snapshot" in version.lower():
        inventory.findings.append(
            DependencyFinding(
                rule_id="android.gradle-snapshot-dependency",
                title="Dependency is a snapshot build",
                category="dependency",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                detail=(
                    f"{dependency.coordinate} depends on {version}, a snapshot. Snapshots "
                    f"are replaced in place, so a released app cannot be rebuilt from what "
                    f"it shipped with."
                ),
                recommendation="Move the dependency to a released version.",
                line=line,
            )
        )


def _dedupe(dependencies: list[Dependency]) -> list[Dependency]:
    seen: set[tuple[str, str | None]] = set()
    unique: list[Dependency] = []
    for dependency in dependencies:
        key = (dependency.coordinate, dependency.version)
        if key in seen:
            continue
        seen.add(key)
        unique.append(dependency)
    return sorted(unique, key=lambda dep: (dep.coordinate, dep.version or ""))


__all__ = [
    "Dependency",
    "DependencyFinding",
    "DependencyInventory",
    "GradleParseError",
    "parse_gradle_dependencies",
]
