"""MOB-F: deep links and FileProvider declared in the manifest.

Both are reachable by another app on the device, and both are decided entirely by the
manifest, so they need no emulator and no runtime instrumentation. That is why they are
implemented rather than marked `NOT_RUN`.

The rules kept here, which matter more than coverage:

- A deep link into an exported activity with no `android:autoVerify` is *unverified*: any
  installed app can claim the same host. Reported, because it is the difference between
  a link the owner controls and one any app can intercept.
- A launcher activity is normal and is never flagged for being exported.
- A FileProvider whose `android:grantUriPermissions` is true lets a receiving app pass
  the URI on to a third party; that is the documented leak, not the provider itself.
- A deep link in an activity that is *not* exported is unreachable from outside and is
  not reported.
"""

from __future__ import annotations

from pathlib import Path

from securion.android.manifest import (
    AndroidManifest,
    analyze_manifest,
    parse_manifest_bytes,
)

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.links" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <application android:label="Links">
{components}
  </application>
</manifest>
"""

UNVERIFIED_DEEPLINK = """
    <activity android:name=".HandleLink" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="app.example.test" android:pathPrefix="/open"/>
      </intent-filter>
    </activity>
"""

VERIFIED_DEEPLINK = """
    <activity android:name=".HandleLink" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="app.example.test" android:pathPrefix="/open"/>
      </intent-filter>
    </activity>
"""

CUSTOM_SCHEME_DEEPLINK = """
    <activity android:name=".HandleLink" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="myapp"/>
      </intent-filter>
    </activity>
"""

DEEPLINK_NOT_EXPORTED = """
    <activity android:name=".HandleLink" android:exported="false">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="app.example.test"/>
      </intent-filter>
    </activity>
"""

LAUNCHER = """
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
"""

GRANTING_PROVIDER = """
    <provider android:name=".Files" android:authorities="com.example.links.files"
        android:exported="false" android:grantUriPermissions="true">
      <meta-data android:name="android.support.FILE_PROVIDER_PATHS"
          android:resource="@xml/file_paths"/>
    </provider>
"""

UNGRANTING_PROVIDER = """
    <provider android:name=".Files" android:authorities="com.example.links.files"
        android:exported="false" android:grantUriPermissions="false">
      <meta-data android:name="android.support.FILE_PROVIDER_PATHS"
          android:resource="@xml/file_paths"/>
    </provider>
"""


def manifest_of(components: str) -> AndroidManifest:
    return parse_manifest_bytes(MANIFEST.format(components=components).encode("utf-8"))


def findings_of(components: str):
    return analyze_manifest(manifest_of(components))


def rule_ids(components: str) -> set[str]:
    return {finding.source_rule_id for finding in findings_of(components)}


class TestDeepLinks:
    def test_an_unverified_https_deep_link_is_reported(self) -> None:
        ids = rule_ids(UNVERIFIED_DEEPLINK)

        assert "android.deeplink-unverified" in ids

    def test_an_auto_verified_deep_link_is_quiet(self) -> None:
        assert "android.deeplink-unverified" not in rule_ids(VERIFIED_DEEPLINK)

    def test_a_custom_scheme_deep_link_is_reported_as_less_severe(self) -> None:
        """A custom scheme cannot be verified at all, and any app may claim it. It is
        reported, but not at the severity of an unverified https host."""
        finding = next(
            f
            for f in findings_of(CUSTOM_SCHEME_DEEPLINK)
            if f.source_rule_id == "android.deeplink-unverified"
        )

        assert finding.severity.value in {"low", "medium"}

    def test_a_deep_link_on_a_non_exported_activity_is_not_reported(self) -> None:
        """Unreachable from another app, so there is nothing to intercept."""
        assert "android.deeplink-unverified" not in rule_ids(DEEPLINK_NOT_EXPORTED)

    def test_the_finding_names_the_host(self) -> None:
        finding = next(
            f
            for f in findings_of(UNVERIFIED_DEEPLINK)
            if f.source_rule_id == "android.deeplink-unverified"
        )

        assert "app.example.test" in finding.description

    def test_the_finding_recommends_a_link_verification_asset(self) -> None:
        finding = next(
            f
            for f in findings_of(UNVERIFIED_DEEPLINK)
            if f.source_rule_id == "android.deeplink-unverified"
        )

        assert "autoVerify" in finding.recommendation or "assetlinks" in finding.recommendation


class TestLauncherIsNormal:
    def test_a_launcher_activity_is_not_flagged_for_being_exported(self) -> None:
        """Every app has one. Flagging it is the false positive that trains an operator
        to ignore the report."""
        assert "android.exported-component-unprotected" not in rule_ids(LAUNCHER)

    def test_a_launcher_activity_produces_no_deep_link_finding(self) -> None:
        assert "android.deeplink-unverified" not in rule_ids(LAUNCHER)


class TestFileProvider:
    def test_a_provider_granting_uri_permissions_is_reported(self) -> None:
        ids = rule_ids(GRANTING_PROVIDER)

        assert "android.provider-grant-uri-permissions" in ids

    def test_a_provider_not_granting_is_quiet(self) -> None:
        assert "android.provider-grant-uri-permissions" not in rule_ids(UNGRANTING_PROVIDER)

    def test_the_finding_explains_the_leak_path(self) -> None:
        finding = next(
            f
            for f in findings_of(GRANTING_PROVIDER)
            if f.source_rule_id == "android.provider-grant-uri-permissions"
        )

        assert "third" in finding.description.lower() or "grant" in finding.recommendation.lower()


class TestReportShape:
    def test_every_new_finding_has_a_location_and_a_recommendation(self) -> None:
        new = [
            f
            for f in findings_of(UNVERIFIED_DEEPLINK + GRANTING_PROVIDER)
            if f.source_rule_id
            in {"android.deeplink-unverified", "android.provider-grant-uri-permissions"}
        ]

        assert new
        for finding in new:
            assert finding.recommendation
            assert finding.code_location is not None
            assert finding.code_location.file_path == "AndroidManifest.xml"

    def test_a_launcher_manifest_produces_nothing(self) -> None:
        assert findings_of(LAUNCHER) == []

    def test_the_source_fixture_still_parses(self, tmp_path: Path) -> None:
        """The new attribute reads must not break the existing text-manifest path."""
        path = tmp_path / "AndroidManifest.xml"
        path.write_text(MANIFEST.format(components=UNVERIFIED_DEEPLINK), encoding="utf-8")

        manifest = parse_manifest_bytes(path.read_bytes())

        assert manifest.package == "com.example.links"
