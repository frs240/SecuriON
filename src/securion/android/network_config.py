"""Android Network Security Configuration analysis (V2 MOB-D).

The manifest parser reads `android:networkSecurityConfig` and stores the path, but
nothing looked inside the file it names. That file decides the real policy: an app with
`android:usesCleartextTraffic="false"` whose config permits cleartext for a host has, in
practice, permitted cleartext, because the config wins.

The XML comes out of an untrusted artifact, so it is parsed defensively. `defusedxml` is
preferred when it is installed; the standard library path then refuses any document with
a `DOCTYPE`, which is what stops a billion-laughs bomb and an external-entity read. The
tests pin both properties rather than trusting the parser to be configured well.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from securion.models import CodeLocation, Confidence, Finding, Severity, ValidationStatus

#: The one root element this file type may have.
_ROOT = "network-security-config"

_ANDROID_NS = "http://schemas.android.com/apk/res/android"


class NetworkConfigError(ValueError):
    """The network security config could not be read safely."""


@dataclass(frozen=True)
class NetworkConfigOutcome:
    """One observation, shaped so the adapter can turn it into a finding."""

    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    detail: str
    recommendation: str
    line: int | None = None
    cwes: tuple[str, ...] = ()

    def to_finding(self, *, asset_id: str, file_path: str) -> Finding:
        return Finding(
            title=self.title,
            description=self.detail,
            recommendation=self.recommendation,
            category=self.category,
            sub_category="network_security_config",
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
            cwe_ids=list(self.cwes),
        )


@dataclass(frozen=True)
class ParsedNetworkConfig:
    """What the file says, reduced to the facts the checks need."""

    has_base_config: bool
    base_cleartext: bool | None
    cleartext_domains: tuple[str, ...]
    trusts_user_certificates: bool
    trusts_system_certificates: bool
    has_debug_overrides: bool
    debug_trusts_user: bool


def parse_network_config(data: bytes) -> ParsedNetworkConfig:
    """Parse the document, refusing anything that could not be parsed safely."""
    root = _parse_safely(data)

    if _local_name(root.tag) != _ROOT:
        raise NetworkConfigError(
            f"unexpected root element {_local_name(root.tag)!r}; expected {_ROOT!r}"
        )

    base = _first_child(root, "base-config")
    debug = _first_child(root, "debug-overrides")

    cleartext_domains: list[str] = []
    for domain_config in _children(root, "domain-config"):
        if _as_bool(domain_config.get("cleartextTrafficPermitted")) is not True:
            continue
        for domain in _children(domain_config, "domain"):
            text = (domain.text or "").strip()
            if text:
                cleartext_domains.append(text)

    trust_anchors = _first_child(base, "trust-anchors") if base is not None else None
    sources = {
        (certificate.get("src") or "").strip().lower()
        for certificate in _children(trust_anchors, "certificates")
    }

    debug_trusts_user = False
    if debug is not None:
        debug_sources = {
            (certificate.get("src") or "").strip().lower()
            for certificate in _children(_first_child(debug, "trust-anchors"), "certificates")
        }
        debug_trusts_user = "user" in debug_sources

    return ParsedNetworkConfig(
        has_base_config=base is not None,
        base_cleartext=(
            _as_bool(base.get("cleartextTrafficPermitted")) if base is not None else None
        ),
        cleartext_domains=tuple(sorted(set(cleartext_domains))),
        trusts_user_certificates="user" in sources,
        trusts_system_certificates="system" in sources,
        has_debug_overrides=debug is not None,
        debug_trusts_user=debug_trusts_user,
    )


def analyse_network_config(parsed: ParsedNetworkConfig) -> list[NetworkConfigOutcome]:
    """Report the weaknesses this file can state."""
    outcomes: list[NetworkConfigOutcome] = []

    if parsed.base_cleartext is True:
        outcomes.append(
            NetworkConfigOutcome(
                rule_id="android.cleartext-base-config",
                title="Network security config permits cleartext for every host",
                category="network",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                detail=(
                    'The base-config sets cleartextTrafficPermitted="true", so plain HTTP '
                    "is allowed to every host the app contacts. This overrides the "
                    "manifest's own cleartext setting, so a manifest that looks hardened "
                    "is not."
                ),
                recommendation=(
                    'Set cleartextTrafficPermitted="false" on the base-config and allow '
                    "it per domain only where a documented legacy host requires it."
                ),
                cwes=("CWE-319: Cleartext Transmission of Sensitive Information",),
            )
        )

    if parsed.cleartext_domains:
        shown = ", ".join(parsed.cleartext_domains[:5])
        if len(parsed.cleartext_domains) > 5:
            shown += f" (+{len(parsed.cleartext_domains) - 5} more)"
        outcomes.append(
            NetworkConfigOutcome(
                rule_id="android.cleartext-domain",
                title="Network security config permits cleartext for specific domains",
                category="network",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                detail=(
                    "These domains may be reached over plain HTTP, so traffic to them is "
                    f"readable and modifiable in transit: {shown}"
                ),
                recommendation=(
                    "Move the listed hosts to HTTPS. If one cannot be, document why and "
                    "keep the exception scoped to that host without includeSubdomains."
                ),
                cwes=("CWE-319: Cleartext Transmission of Sensitive Information",),
            )
        )

    if parsed.trusts_user_certificates and not parsed.trusts_system_certificates:
        outcomes.append(
            NetworkConfigOutcome(
                rule_id="android.user-ca-trust",
                title="Trust anchors are restricted to user-installed certificates",
                category="network",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                detail=(
                    "The base-config trusts only certificates the user installed, so it no "
                    "longer accepts the public certificate authorities. This is either a "
                    "debugging leftover or a pinning setup that also removed system trust."
                ),
                recommendation=(
                    "Trust the system store as well unless the app pins every endpoint, "
                    "in which case document it and keep the user store out of release "
                    "builds."
                ),
            )
        )

    if parsed.debug_trusts_user:
        outcomes.append(
            NetworkConfigOutcome(
                rule_id="android.debug-overrides",
                title="Debug overrides trust user-installed certificates",
                category="network",
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                detail=(
                    "A debug-overrides block trusts the user certificate store. Android "
                    "applies it only to debuggable builds, so this is expected during "
                    "development and is a problem only if the block ships in a release "
                    "build, which `android:debuggable` in the manifest would reveal."
                ),
                recommendation=(
                    "Keep debug-overrides in a debug-only resource, and confirm release "
                    "builds apply a config without it."
                ),
            )
        )

    return outcomes


# -- parsing helpers --------------------------------------------------------


def _parse_safely(data: bytes) -> Any:
    """Parse defensively, preferring defusedxml and refusing a DOCTYPE otherwise."""
    try:
        from defusedxml.ElementTree import fromstring  # type: ignore[import-not-found]
    except ImportError:
        from xml.etree import ElementTree

        text = data.decode("utf-8", errors="replace")
        if "<!DOCTYPE" in text.upper():
            raise NetworkConfigError(
                "the document declares a DOCTYPE; refusing to parse an untrusted external "
                "entity declaration. Install defusedxml for a parser that handles this."
            ) from None
        try:
            return ElementTree.fromstring(text)
        except ElementTree.ParseError as exc:
            raise NetworkConfigError(f"not valid XML: {exc}") from None

    try:
        return fromstring(data)
    except Exception as exc:
        raise NetworkConfigError(f"not valid XML: {exc}") from None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _children(element: Any, name: str) -> list[Any]:
    if element is None:
        return []
    return [child for child in element if _local_name(child.tag) == name]


def _first_child(element: Any, name: str) -> Any | None:
    found = _children(element, name)
    return found[0] if found else None


def _as_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


__all__ = [
    "NetworkConfigError",
    "NetworkConfigOutcome",
    "ParsedNetworkConfig",
    "analyse_network_config",
    "parse_network_config",
]
