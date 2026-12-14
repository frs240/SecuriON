"""Android manifest model and its security checks.

Parses either the compiled binary manifest from an APK or the source XML from a
repository, then reports the platform configuration issues from
`SECURITY_TEST_MATRIX.md` section 4: debuggable builds, cleartext traffic, exported
components, backup, target SDK age and permission review.

Two deliberate positions:

- Presence of a permission is not a vulnerability. A permission that grants access to
  user data is raised as `informational`/`needs_review`, so a reviewer decides.
- An exported launcher activity is normal. Every app has one, and flagging it is the
  kind of noise that trains an operator to ignore the output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from xml.etree import ElementTree

from securion.android.axml import AxmlElement, AxmlParseError, parse_axml
from securion.models import (
    CodeLocation,
    Confidence,
    Finding,
    Severity,
    ValidationStatus,
)

MANIFEST_PATH = "AndroidManifest.xml"
ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"
_NS = f"{{{ANDROID_NS_URI}}}"

#: Target SDK below which the platform applies legacy, weaker defaults.
MIN_ACCEPTABLE_TARGET_SDK = 33

#: Permissions that expose personal data or powerful capabilities. Reviewed, not
#: reported as vulnerabilities: many apps have a legitimate reason.
SENSITIVE_PERMISSIONS: dict[str, str] = {
    "android.permission.READ_CONTACTS": "contacts",
    "android.permission.WRITE_CONTACTS": "contacts",
    "android.permission.READ_CALL_LOG": "call log",
    "android.permission.WRITE_CALL_LOG": "call log",
    "android.permission.READ_SMS": "SMS messages",
    "android.permission.RECEIVE_SMS": "SMS messages",
    "android.permission.SEND_SMS": "SMS sending",
    "android.permission.READ_PHONE_STATE": "phone state",
    "android.permission.ACCESS_FINE_LOCATION": "precise location",
    "android.permission.ACCESS_COARSE_LOCATION": "approximate location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "location in the background",
    "android.permission.CAMERA": "camera",
    "android.permission.RECORD_AUDIO": "microphone",
    "android.permission.READ_EXTERNAL_STORAGE": "external storage",
    "android.permission.WRITE_EXTERNAL_STORAGE": "external storage",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "all files",
    "android.permission.GET_ACCOUNTS": "account list",
    "android.permission.CALL_PHONE": "placing calls",
    "android.permission.REQUEST_INSTALL_PACKAGES": "installing packages",
    "android.permission.SYSTEM_ALERT_WINDOW": "drawing over other apps",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility service",
    "android.permission.QUERY_ALL_PACKAGES": "installed app list",
}

#: Component kinds whose export is worth reporting. A launcher activity is excluded
#: by the intent-filter check rather than by kind.
_COMPONENT_KINDS = ("activity", "activity-alias", "service", "receiver", "provider")

#: Intent action/category that marks the launch activity.
_LAUNCHER_CATEGORY = "android.intent.category.LAUNCHER"
_MAIN_ACTION = "android.intent.action.MAIN"

#: Actions that make an exported receiver reachable by a system or third-party
#: broadcast, which raises the stakes on an unprotected receiver.
_SENSITIVE_ACTIONS = ("android.intent.action.BOOT_COMPLETED",)


@dataclass
class Component:
    """One declared Android component."""

    kind: str
    name: str
    exported: bool | None
    permission: str | None = None
    line: int = 0
    intent_actions: tuple[str, ...] = ()
    intent_categories: tuple[str, ...] = ()
    grant_uri_permissions: bool = False
    #: True when any intent-filter declares android:autoVerify="true". Android verifies
    #: an https host against the site's assetlinks.json only when this is set.
    auto_verify: bool = False
    #: `scheme://host` for each <data> element that makes this component linkable.
    deep_link_hosts: tuple[str, ...] = ()

    @property
    def is_launcher(self) -> bool:
        return _MAIN_ACTION in self.intent_actions and _LAUNCHER_CATEGORY in self.intent_categories

    @property
    def effectively_exported(self) -> bool:
        """An explicit flag wins; otherwise the pre-Android-12 default applies.

        Before API 31 a component with an intent filter was exported by default.
        Reporting `None` as "not exported" would hide exactly the components this
        analysis exists to find.
        """
        if self.exported is not None:
            return self.exported
        return bool(self.intent_actions)


@dataclass
class AndroidManifest:
    """The parts of a manifest that matter for a security review."""

    package: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    declared_permissions: list[str] = field(default_factory=list)
    debuggable: bool = False
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    network_security_config: str | None = None
    components: list[Component] = field(default_factory=list)
    main_activity: str | None = None
    source_format: str = "unknown"
    #: Line of each element a finding points at, keyed by element name. The compiled
    #: manifest carries these; a source manifest has no compiled line data, so the
    #: values stay 0 and a finding reports the file without a line rather than
    #: inventing one.
    lines: dict[str, int] = field(default_factory=dict)


#: Text form of a manifest, used when a repository has the source XML.
_XML_NS_STRIP = re.compile(r"^\{[^}]*\}")


def parse_manifest_bytes(data: bytes) -> AndroidManifest:
    """Parse a manifest from either the compiled binary or the source text form."""
    if data.lstrip()[:1] == b"<":
        return _parse_text_manifest(data)
    try:
        return _parse_binary_manifest(data)
    except AxmlParseError:
        # Fall back to the text parser with a clearer message than "not binary XML",
        # because a repository can also hold a manifest that merely looks odd.
        try:
            return _parse_text_manifest(data)
        except ElementTree.ParseError as exc:
            raise AxmlParseError(
                f"manifest is neither readable binary XML nor well-formed text XML: {exc}"
            ) from exc


def _parse_binary_manifest(data: bytes) -> AndroidManifest:
    roots = parse_axml(data)
    if not roots:
        raise AxmlParseError("binary manifest contains no elements")
    root = roots[0]
    if root.name != "manifest":
        raise AxmlParseError(f"binary manifest root is {root.name!r}, expected 'manifest'")

    manifest = AndroidManifest(
        package=(root.attr("package") or "").strip(),
        version_name=(root.attr("versionName") or "").strip(),
        version_code=(root.attr("versionCode") or "").strip(),
        source_format="binary",
    )

    for element in root.children:
        _apply_element(manifest, element)

    for element in root.descendants("uses-permission"):
        name = element.attr("name")
        if name:
            manifest.permissions.append(name)
            # Record where each permission is declared, so its finding points at the
            # right line instead of at the file as a whole.
            if element.line > 0:
                manifest.lines.setdefault(f"permission:{name}", element.line)
    manifest.permissions = sorted(set(manifest.permissions))
    manifest.declared_permissions = sorted(set(manifest.declared_permissions))
    return manifest


def _apply_element(manifest: AndroidManifest, element: AxmlElement) -> None:
    name = element.name
    if element.line > 0:
        manifest.lines.setdefault(name, element.line)
    if name == "uses-sdk":
        manifest.min_sdk = element.attr_int("minSdkVersion")
        manifest.target_sdk = element.attr_int("targetSdkVersion")
    elif name == "application":
        manifest.debuggable = element.attr_bool("debuggable") or False
        manifest.allow_backup = element.attr_bool("allowBackup")
        manifest.uses_cleartext_traffic = element.attr_bool("usesCleartextTraffic")
        manifest.network_security_config = element.attr("networkSecurityConfig")
        for child in element.children:
            _apply_component(manifest, child)
            if child.name in ("activity", "activity-alias"):
                actions = [a.attr("name") for a in child.descendants("action")]
                categories = [c.attr("name") for c in child.descendants("category")]
                if _MAIN_ACTION in actions and _LAUNCHER_CATEGORY in categories:
                    manifest.main_activity = _qualify(child.attr("name") or "", manifest.package)
    elif name == "permission":
        declared = element.attr("name")
        if declared:
            manifest.declared_permissions.append(declared)


def _apply_component(manifest: AndroidManifest, element: AxmlElement) -> None:
    if element.name not in _COMPONENT_KINDS:
        return
    raw_name = element.attr("name") or ""
    if not raw_name:
        return
    actions = tuple(a.attr("name") or "" for a in element.descendants("action"))
    categories = tuple(c.attr("name") or "" for c in element.descendants("category"))
    # An activity-alias points at another activity; the target is what a caller reaches.
    target = element.attr("targetActivity")
    if element.name == "activity-alias" and target:
        raw_name = target

    manifest.components.append(
        Component(
            kind="activity" if element.name == "activity-alias" else element.name,
            name=_qualify(raw_name, manifest.package),
            exported=element.attr_bool("exported"),
            permission=(element.attr("permission") or "").strip() or None,
            line=element.line,
            intent_actions=actions,
            intent_categories=categories,
            grant_uri_permissions=element.attr_bool("grantUriPermissions") or False,
            auto_verify=_any_intent_filter_auto_verified(element),
            deep_link_hosts=_deep_link_hosts(element),
        )
    )


def _any_intent_filter_auto_verified(element: AxmlElement) -> bool:
    """Whether any intent-filter sets android:autoVerify="true".

    Without it, an https deep link is *unverified*: Android never checks the site's
    assetlinks.json, so any installed app can register the same host and receive the
    link first.
    """
    for filter_element in element.children:
        if filter_element.name != "intent-filter":
            continue
        if filter_element.attr_bool("autoVerify") is True:
            return True
    return False


def _deep_link_hosts(element: AxmlElement) -> tuple[str, ...]:
    """`scheme://host` for each <data> element that makes this component linkable.

    A <data> with only a scheme is a custom-scheme link, which cannot be verified at
    all; it is recorded as `scheme://`.
    """
    hosts: list[str] = []
    for data_element in element.descendants("data"):
        scheme = (data_element.attr("scheme") or "").strip()
        host = (data_element.attr("host") or "").strip()
        if scheme or host:
            hosts.append(f"{scheme}://{host}" if host else f"{scheme}://")
    return tuple(dict.fromkeys(hosts))


def _any_element_auto_verified(element: Any, *, namespace: str) -> bool:
    """`autoVerify` for the ElementTree path, whose attribute keys carry a namespace."""
    for filter_element in element.findall("intent-filter"):
        value = filter_element.get(f"{namespace}autoVerify") or filter_element.get("autoVerify")
        if value is not None and str(value).strip().lower() == "true":
            return True
    return False


def _element_deep_link_hosts(element: Any, *, namespace: str) -> tuple[str, ...]:
    """`<data>` values for the ElementTree path."""
    hosts: list[str] = []
    for data_element in element.findall("intent-filter/data"):
        scheme = (
            data_element.get(f"{namespace}scheme") or data_element.get("scheme") or ""
        ).strip()
        host = (data_element.get(f"{namespace}host") or data_element.get("host") or "").strip()
        if scheme or host:
            hosts.append(f"{scheme}://{host}" if host else f"{scheme}://")
    return tuple(dict.fromkeys(hosts))


def _qualify(name: str, package: str) -> str:
    """Expand the shorthand an Android manifest uses.

    ``.MainActivity`` means ``<package>.MainActivity``; a bare ``MainActivity`` does
    too. Reporting the shorthand would make a finding unsearchable in the tree.
    """
    if not name:
        return name
    if name.startswith("."):
        return f"{package}{name}" if package else name.lstrip(".")
    if "." not in name and package:
        return f"{package}.{name}"
    return name


def _parse_text_manifest(data: bytes) -> AndroidManifest:
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise AxmlParseError(f"manifest is not well-formed XML: {exc}") from exc

    manifest = AndroidManifest(
        package=(root.get("package") or "").strip(),
        version_name=(root.get(f"{_NS}versionName") or root.get("versionName") or "").strip(),
        version_code=(root.get(f"{_NS}versionCode") or root.get("versionCode") or "").strip(),
        source_format="text",
    )

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        manifest.min_sdk = _int_or_none(
            uses_sdk.get(f"{_NS}minSdkVersion") or uses_sdk.get("minSdkVersion")
        )
        manifest.target_sdk = _int_or_none(
            uses_sdk.get(f"{_NS}targetSdkVersion") or uses_sdk.get("targetSdkVersion")
        )

    for element in root.findall("uses-permission"):
        name = element.get(f"{_NS}name") or element.get("name")
        if name:
            manifest.permissions.append(name)
    for element in root.findall("permission"):
        name = element.get(f"{_NS}name") or element.get("name")
        if name:
            manifest.declared_permissions.append(name)

    application = root.find("application")
    if application is not None:
        manifest.debuggable = _bool_or_false(application.get(f"{_NS}debuggable"))
        manifest.allow_backup = _bool_or_none(application.get(f"{_NS}allowBackup"))
        manifest.uses_cleartext_traffic = _bool_or_none(
            application.get(f"{_NS}usesCleartextTraffic")
        )
        manifest.network_security_config = application.get(f"{_NS}networkSecurityConfig")
        for child in application:
            kind = _local(child.tag)
            if kind not in _COMPONENT_KINDS:
                continue
            raw_name = child.get(f"{_NS}name") or child.get("name") or ""
            if not raw_name:
                continue
            actions = tuple(
                (a.get(f"{_NS}name") or a.get("name") or "")
                for a in child.findall("intent-filter/action")
            )
            categories = tuple(
                (c.get(f"{_NS}name") or c.get("name") or "")
                for c in child.findall("intent-filter/category")
            )
            target = child.get(f"{_NS}targetActivity") or child.get("targetActivity")
            if kind == "activity-alias" and target:
                raw_name = target
            manifest.components.append(
                Component(
                    kind="activity" if kind == "activity-alias" else kind,
                    name=_qualify(raw_name, manifest.package),
                    exported=_bool_or_none(child.get(f"{_NS}exported")),
                    permission=(child.get(f"{_NS}permission") or "").strip() or None,
                    line=0,
                    intent_actions=actions,
                    intent_categories=categories,
                    grant_uri_permissions=_bool_or_false(child.get(f"{_NS}grantUriPermissions")),
                    auto_verify=_any_element_auto_verified(child, namespace=_NS),
                    deep_link_hosts=_element_deep_link_hosts(child, namespace=_NS),
                )
            )
            if _MAIN_ACTION in actions and _LAUNCHER_CATEGORY in categories:
                manifest.main_activity = _qualify(raw_name, manifest.package)

    manifest.permissions = sorted(set(manifest.permissions))
    manifest.declared_permissions = sorted(set(manifest.declared_permissions))
    return manifest


def _local(tag: str) -> str:
    return _XML_NS_STRIP.sub("", tag)


def _int_or_none(value: str | None) -> int | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        # A codename such as "S" is legal in a source manifest.
        return None


def _bool_or_none(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.strip().lower() in {"true", "1"}


def _bool_or_false(value: str | None) -> bool:
    return _bool_or_none(value) is True


# -- checks ------------------------------------------------------------------


def _location(line: int) -> CodeLocation:
    """A manifest finding always points at AndroidManifest.xml.

    A line is included only when the manifest supplied one. A source-tree manifest
    has no compiled line data, so the location names the file and stops there.
    """
    if line > 0:
        return CodeLocation(file_path=MANIFEST_PATH, start_line=line)
    return CodeLocation(file_path=MANIFEST_PATH)


def _finding(
    *,
    check_id: str,
    title: str,
    category: str,
    severity: Severity,
    detail: str,
    recommendation: str,
    line: int = 0,
    confidence: Confidence = Confidence.HIGH,
    validation: ValidationStatus = ValidationStatus.CONFIRMED,
) -> Finding:
    return Finding(
        title=title,
        description=detail,
        impact=detail,
        recommendation=recommendation,
        category="android_configuration",
        sub_category=category,
        asset_id=MANIFEST_PATH,
        location=MANIFEST_PATH,
        code_location=_location(line),
        severity=severity,
        confidence=confidence,
        validation_status=validation,
        source_adapter="securion-android-manifest",
        source_rule_id=check_id,
        cwe_ids=[],
    )


def analyze_manifest(manifest: AndroidManifest) -> list[Finding]:
    """Report the manifest configuration issues, most serious first."""
    findings: list[Finding] = []

    findings.extend(_deep_link_findings(manifest))
    findings.extend(_provider_findings(manifest))

    if manifest.debuggable:
        findings.append(
            _finding(
                check_id="android.debuggable",
                title="Application is debuggable",
                category="debuggable",
                severity=Severity.HIGH,
                detail=(
                    "android:debuggable is true. On a debuggable build any process that "
                    "can reach the device over ADB may attach to the application, read "
                    "its memory and run code inside its process."
                ),
                recommendation=(
                    "Remove android:debuggable from the release manifest; let the build "
                    "type supply it."
                ),
                line=_application_line(manifest),
            )
        )

    if manifest.uses_cleartext_traffic is True:
        findings.append(
            _finding(
                check_id="android.cleartext-traffic",
                title="Cleartext HTTP traffic is permitted",
                category="network",
                severity=Severity.MEDIUM,
                detail=(
                    "android:usesCleartextTraffic is true, so the application will accept "
                    "plain HTTP. On a hostile network the traffic can be read and altered."
                ),
                recommendation=(
                    "Set android:usesCleartextTraffic to false and, if any host still "
                    "needs plain HTTP, allow just that host in a network security config."
                ),
                line=_application_line(manifest),
            )
        )
    elif (
        manifest.uses_cleartext_traffic is None
        and manifest.target_sdk is not None
        and manifest.target_sdk < 28
    ):
        findings.append(
            _finding(
                check_id="android.cleartext-traffic",
                title="Cleartext HTTP traffic is permitted by default",
                category="network",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                detail=(
                    f"targetSdkVersion is {manifest.target_sdk}, below 28, and "
                    "usesCleartextTraffic is unset. On these targets the platform permits "
                    "plain HTTP by default."
                ),
                recommendation=(
                    "Raise targetSdkVersion to at least 28, which makes cleartext opt-in, "
                    "and keep it off."
                ),
                line=_application_line(manifest),
            )
        )

    if manifest.target_sdk is None:
        findings.append(
            _finding(
                check_id="android.target-sdk-missing",
                title="No targetSdkVersion declared",
                category="platform",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                detail=(
                    "The manifest declares no targetSdkVersion, so the platform cannot "
                    "apply the compatibility behaviour the application was tested against."
                ),
                recommendation="Declare targetSdkVersion and keep it current.",
            )
        )
    elif manifest.target_sdk < MIN_ACCEPTABLE_TARGET_SDK:
        findings.append(
            _finding(
                check_id="android.old-target-sdk",
                title="targetSdkVersion is below current guidance",
                category="platform",
                severity=Severity.MEDIUM,
                detail=(
                    f"targetSdkVersion is {manifest.target_sdk}. Google Play requires a "
                    f"recent target, and older targets opt out of platform hardening such "
                    f"as scoped storage and stricter component export defaults."
                ),
                recommendation=(
                    f"Raise targetSdkVersion to at least {MIN_ACCEPTABLE_TARGET_SDK} and "
                    "retest the affected behaviour."
                ),
                line=_uses_sdk_line(manifest),
            )
        )

    if manifest.allow_backup is True:
        findings.append(
            _finding(
                check_id="android.allow-backup",
                title="Application data can be backed up",
                category="data_storage",
                severity=Severity.LOW,
                detail=(
                    "android:allowBackup is true, so application data can be extracted "
                    "through the platform backup mechanism on a device where it is enabled."
                ),
                recommendation=(
                    "Set android:allowBackup to false, or exclude sensitive files with "
                    "android:fullBackupContent."
                ),
                line=_application_line(manifest),
            )
        )

    findings.extend(_component_findings(manifest))
    findings.extend(_permission_findings(manifest))

    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFORMATIONAL: 4,
        Severity.UNKNOWN: 5,
    }
    findings.sort(key=lambda f: (severity_order[f.severity], f.source_rule_id or "", f.title))
    return findings


def _deep_link_findings(manifest: AndroidManifest) -> list[Finding]:
    """A deep link another app could intercept (MOB-F).

    An https host is verifiable through the site's assetlinks.json, and Android checks it
    only when the intent filter sets android:autoVerify="true". Without that, any
    installed app can declare the same host and receive the link first. A custom scheme
    cannot be verified at all, and is reported at a lower severity because apps that use
    one have no alternative.
    """
    findings: list[Finding] = []
    for component in manifest.components:
        if not component.deep_link_hosts or not component.effectively_exported:
            continue
        if component.is_launcher:
            continue
        if component.auto_verify and all(
            host.startswith("https://") for host in component.deep_link_hosts
        ):
            continue
        http_hosts = [
            host for host in component.deep_link_hosts if host.startswith(("http://", "https://"))
        ]
        custom = [host for host in component.deep_link_hosts if host not in http_hosts]
        detail = (
            f"{component.name} handles {', '.join(component.deep_link_hosts)} and is reachable "
            f"from another app."
        )
        if http_hosts:
            detail += (
                " The https host is not auto-verified, so Android never checks the site's "
                "assetlinks.json and any installed app can declare the same host and "
                "receive the link instead."
            )
        if custom:
            detail += (
                " A custom scheme cannot be verified at all; any app may register it, so "
                "never treat its content as trusted."
            )
        findings.append(
            _finding(
                check_id="android.deeplink-unverified",
                title="Deep link is not verified against the host",
                category="ipc",
                severity=Severity.MEDIUM if http_hosts else Severity.LOW,
                confidence=Confidence.MEDIUM,
                detail=detail,
                recommendation=(
                    'Add android:autoVerify="true" to the intent filter and publish an '
                    "assetlinks.json listing this app's signing fingerprint. For a custom "
                    "scheme, validate every parameter before use."
                ),
                line=component.line,
            )
        )
    return findings


def _provider_findings(manifest: AndroidManifest) -> list[Finding]:
    """A ContentProvider that lets a receiver pass its URI on (MOB-F).

    `android:grantUriPermissions="true"` permits the app that received the URI to grant
    it to a third app. That is how a FileProvider leaks a file beyond the intended
    recipient, and it is the behaviour worth reporting rather than the provider itself.
    """
    findings: list[Finding] = []
    for component in manifest.components:
        if component.kind != "provider" or not component.grant_uri_permissions:
            continue
        findings.append(
            _finding(
                check_id="android.provider-grant-uri-permissions",
                title="Content provider allows the URI grant to be passed on",
                category="ipc",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                detail=(
                    f'{component.name} sets android:grantUriPermissions="true", so an app '
                    f"that is handed one of its URIs can grant that access to a third app. "
                    f"A shared file can therefore reach an app the sender did not choose."
                ),
                recommendation=(
                    "Keep grantUriPermissions only where a URI must be shared, scope "
                    "file_paths narrowly, and set FLAG_GRANT_READ_URI_PERMISSION per "
                    "share rather than globally."
                ),
                line=component.line,
            )
        )
    return findings


def _application_line(manifest: AndroidManifest) -> int:
    """Line of <application> in the compiled manifest, or 0 when unknown."""
    return manifest.lines.get("application", 0)


def _uses_sdk_line(manifest: AndroidManifest) -> int:
    return manifest.lines.get("uses-sdk", 0)


def _component_findings(manifest: AndroidManifest) -> list[Finding]:
    findings: list[Finding] = []
    for component in manifest.components:
        if not component.effectively_exported:
            continue
        if component.is_launcher:
            # Every application has one. Reporting it would bury the real findings.
            continue

        protected = bool(component.permission)

        if component.kind == "provider":
            findings.append(
                _finding(
                    check_id="android.exported-provider",
                    title="Content provider is exported",
                    category="exported_component",
                    severity=Severity.HIGH,
                    detail=(
                        f"{component.name} is exported"
                        + (" with a permission" if protected else " without a permission")
                        + ". An exported provider is reachable by other applications on "
                        "the device; a URI permission or a missing check inside the "
                        "provider can expose or alter its data."
                    ),
                    recommendation=(
                        "Set android:exported to false unless another application must "
                        "reach it, and enforce the caller's identity inside the provider."
                    ),
                    line=component.line,
                )
            )
            continue

        if protected:
            continue

        action_note = ""
        if component.kind == "receiver" and any(
            a in _SENSITIVE_ACTIONS for a in component.intent_actions
        ):
            action_note = (
                " It also listens for a system broadcast, so it can be triggered without "
                "the application being open."
            )

        findings.append(
            _finding(
                check_id="android.exported-component-unprotected",
                title=f"Exported {component.kind} without a permission",
                category="exported_component",
                severity=Severity.MEDIUM,
                detail=(
                    f"{component.name} is exported and declares no android:permission, so "
                    f"any application on the device can start it.{action_note}"
                ),
                recommendation=(
                    "Set android:exported to false, or require a signature-level "
                    "permission, unless the component is genuinely public."
                ),
                line=component.line,
            )
        )
    return findings


def _permission_findings(manifest: AndroidManifest) -> list[Finding]:
    findings: list[Finding] = []
    for permission in manifest.permissions:
        description = SENSITIVE_PERMISSIONS.get(permission)
        if description is None:
            continue
        findings.append(
            _finding(
                check_id="android.sensitive-permission",
                title=f"Application requests access to {description}",
                category="permissions",
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                validation=ValidationStatus.NEEDS_REVIEW,
                detail=(
                    f"The manifest requests {permission}. Requesting a permission is not "
                    f"itself a vulnerability; it becomes one if the access is unnecessary, "
                    f"unexplained to the user, or performed without consent."
                ),
                recommendation=(
                    f"Confirm the application genuinely needs access to {description}, that "
                    "the user is told why, and that the data is not collected without a "
                    "lawful basis."
                ),
                line=manifest.lines.get(f"permission:{permission}", 0),
            )
        )
    return findings


__all__ = [
    "ANDROID_NS_URI",
    "MANIFEST_PATH",
    "MIN_ACCEPTABLE_TARGET_SDK",
    "SENSITIVE_PERMISSIONS",
    "AndroidManifest",
    "Component",
    "analyze_manifest",
    "parse_manifest_bytes",
]
