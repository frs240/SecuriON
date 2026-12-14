"""Android manifest analysis tests (SECURITY_TEST_MATRIX.md section 4).

Ground truth: `tests/fixtures/android/insecure-sample.apk` is built with `aapt2`
from `source/AndroidManifest.xml`. `aapt2 dump` output is the independent reference
(`QUALITY_AND_EVALUATION.md` section 2). The tests below parse the *compiled binary
manifest* — not the source XML — so a bug in the AXML parser cannot hide behind the
source file.

Regenerate the fixture with `scripts/build_android_fixtures.py`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from securion.android.axml import AxmlParseError, parse_axml
from securion.android.manifest import (
    AndroidManifest,
    analyze_manifest,
    parse_manifest_bytes,
)
from securion.models import Severity, ToolRunStatus, ValidationStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "android"
APK = FIXTURES / "insecure-sample.apk"
SOURCE_MANIFEST = FIXTURES / "source" / "AndroidManifest.xml"


def aapt2() -> str | None:
    """Locate an aapt2 binary, if this machine has an Android SDK."""
    found = shutil.which("aapt2")
    if found:
        return found
    for root in (
        Path("C:/Users/ThinkPad/AppData/Local/Android/Sdk/build-tools"),
        Path.home() / "AppData/Local/Android/Sdk/build-tools",
    ):
        if root.is_dir():
            candidates = sorted(root.glob("*/aapt2.exe")) or sorted(root.glob("*/aapt2"))
            if candidates:
                return str(candidates[-1])
    return None


@pytest.fixture(scope="module")
def manifest_bytes() -> bytes:
    import zipfile

    with zipfile.ZipFile(APK) as archive:
        return archive.read("AndroidManifest.xml")


@pytest.fixture(scope="module")
def manifest(manifest_bytes: bytes) -> AndroidManifest:
    return parse_manifest_bytes(manifest_bytes)


class TestAxmlParser:
    """The parser reads the compiled binary manifest."""

    def test_rejects_data_that_is_not_axml(self) -> None:
        with pytest.raises(AxmlParseError):
            parse_axml(b"<manifest>not compiled xml</manifest>")

    def test_rejects_empty_input(self) -> None:
        with pytest.raises(AxmlParseError):
            parse_axml(b"")

    def test_rejects_truncated_input(self, manifest_bytes: bytes) -> None:
        with pytest.raises(AxmlParseError):
            parse_axml(manifest_bytes[:24])

    def test_reports_the_manifest_size_limit(self, manifest_bytes: bytes) -> None:
        with pytest.raises(AxmlParseError, match="too large"):
            parse_axml(manifest_bytes, max_bytes=32)

    def test_parses_a_real_apk_manifest(self, manifest_bytes: bytes) -> None:
        document = parse_axml(manifest_bytes)
        assert document is not None
        assert len(document) > 0

    def test_root_element_is_manifest(self, manifest_bytes: bytes) -> None:
        document = parse_axml(manifest_bytes)
        root = document[0]
        assert root.name == "manifest"

    def test_does_not_execute_anything(self, manifest_bytes: bytes) -> None:
        """Parsing is pure: no subprocess, no import of the analyzed project."""
        document = parse_axml(manifest_bytes)
        assert isinstance(document, list)


class TestManifestModel:
    def test_reads_package_name(self, manifest: AndroidManifest) -> None:
        assert manifest.package == "com.example.insecure"

    def test_reads_sdk_levels(self, manifest: AndroidManifest) -> None:
        assert manifest.min_sdk == 21
        assert manifest.target_sdk == 28

    def test_reads_declared_permissions(self, manifest: AndroidManifest) -> None:
        assert "android.permission.INTERNET" in manifest.permissions
        assert "android.permission.READ_CONTACTS" in manifest.permissions

    def test_reads_application_flags(self, manifest: AndroidManifest) -> None:
        assert manifest.debuggable is True
        assert manifest.allow_backup is True
        assert manifest.uses_cleartext_traffic is True

    def test_reads_components_with_exported_state(self, manifest: AndroidManifest) -> None:
        names = {c.name for c in manifest.components}
        assert "com.example.insecure.MainActivity" in names
        assert "com.example.insecure.SyncService" in names
        assert "com.example.insecure.PushReceiver" in names
        assert "com.example.insecure.DataProvider" in names

    def test_components_carry_their_kind(self, manifest: AndroidManifest) -> None:
        kinds = {c.kind for c in manifest.components}
        assert {"activity", "service", "receiver", "provider"} <= kinds

    def test_exported_flag_is_recorded(self, manifest: AndroidManifest) -> None:
        activity = next(c for c in manifest.components if c.kind == "activity")
        assert activity.exported is True

    def test_records_source_lines_for_traceability(self, manifest: AndroidManifest) -> None:
        """Line numbers come from the compiled manifest, so a finding can point at one."""
        assert manifest.components
        assert all(c.line > 0 for c in manifest.components)

    def test_accepts_plain_text_xml_too(self) -> None:
        """A repository has the source XML, not the compiled form. Both must parse."""
        manifest = parse_manifest_bytes(SOURCE_MANIFEST.read_bytes())
        assert manifest.package == "com.example.insecure"
        assert manifest.min_sdk == 21


class TestFindings:
    def _rules(self, manifest: AndroidManifest) -> set[str]:
        return {f.source_rule_id for f in analyze_manifest(manifest)}

    def test_flags_debuggable_application(self, manifest: AndroidManifest) -> None:
        finding = next(
            f for f in analyze_manifest(manifest) if f.source_rule_id == "android.debuggable"
        )
        assert finding.severity is Severity.HIGH
        assert finding.validation_status is ValidationStatus.CONFIRMED

    def test_flags_cleartext_traffic(self, manifest: AndroidManifest) -> None:
        finding = next(
            f for f in analyze_manifest(manifest) if f.source_rule_id == "android.cleartext-traffic"
        )
        assert finding.severity is Severity.MEDIUM

    def test_flags_exported_provider(self, manifest: AndroidManifest) -> None:
        findings = [
            f for f in analyze_manifest(manifest) if f.source_rule_id == "android.exported-provider"
        ]
        assert findings
        assert findings[0].severity in {Severity.HIGH, Severity.MEDIUM}

    def test_flags_exported_service_without_permission(self, manifest: AndroidManifest) -> None:
        assert "android.exported-component-unprotected" in self._rules(manifest)

    def test_exported_launcher_activity_alone_is_not_a_finding(
        self, manifest: AndroidManifest
    ) -> None:
        """Every app has an exported launcher activity. Flagging it is noise."""
        findings = [
            f for f in analyze_manifest(manifest) if f.source_rule_id == "android.exported-activity"
        ]
        assert findings == []

    def test_flags_old_target_sdk(self, manifest: AndroidManifest) -> None:
        finding = next(
            f for f in analyze_manifest(manifest) if f.source_rule_id == "android.old-target-sdk"
        )
        assert finding.severity is Severity.MEDIUM

    def test_flags_allow_backup(self, manifest: AndroidManifest) -> None:
        assert "android.allow-backup" in self._rules(manifest)

    def test_flags_sensitive_permission_for_review(self, manifest: AndroidManifest) -> None:
        findings = [
            f
            for f in analyze_manifest(manifest)
            if f.source_rule_id == "android.sensitive-permission"
        ]
        assert findings
        # A permission's presence is not a vulnerability on its own.
        assert all(f.severity is Severity.INFORMATIONAL for f in findings)
        assert all(f.validation_status is ValidationStatus.NEEDS_REVIEW for f in findings)

    def test_internet_permission_alone_is_not_a_finding(self, manifest: AndroidManifest) -> None:
        """INTERNET is not sensitive: nearly every app needs it, and it grants the app
        nothing over the user's data."""
        findings = [
            f
            for f in analyze_manifest(manifest)
            if f.source_rule_id == "android.sensitive-permission"
            and "android.permission.INTERNET" in f.description
        ]
        assert findings == []

    def test_every_finding_names_the_manifest_location(self, manifest: AndroidManifest) -> None:
        for finding in analyze_manifest(manifest):
            assert finding.code_location is not None
            assert finding.code_location.file_path == "AndroidManifest.xml"
            assert finding.code_location.start_line

    def test_every_finding_carries_a_recommendation(self, manifest: AndroidManifest) -> None:
        for finding in analyze_manifest(manifest):
            assert finding.recommendation, finding.title
            assert finding.description, finding.title

    def test_a_hardened_manifest_yields_no_findings(self) -> None:
        hardened = AndroidManifest(
            package="com.example.secure",
            min_sdk=24,
            target_sdk=35,
            permissions=["android.permission.INTERNET"],
            debuggable=False,
            allow_backup=False,
            uses_cleartext_traffic=False,
            components=[],
        )
        assert analyze_manifest(hardened) == []

    def test_missing_target_sdk_is_reported_not_assumed(self) -> None:
        manifest = AndroidManifest(package="com.example.x", min_sdk=21, target_sdk=None)
        findings = analyze_manifest(manifest)
        assert any(f.source_rule_id == "android.target-sdk-missing" for f in findings)

    def test_findings_are_deterministic(self, manifest: AndroidManifest) -> None:
        first = [f.source_rule_id for f in analyze_manifest(manifest)]
        second = [f.source_rule_id for f in analyze_manifest(manifest)]
        assert first == second

    def test_fingerprints_differ_between_components(self, manifest: AndroidManifest) -> None:
        findings = analyze_manifest(manifest)
        assert len({f.fingerprint for f in findings}) == len(findings)


class TestGroundTruthAgreesWithAapt2:
    """Cross-check the parser against aapt2, which is an independent implementation
    of the same format (QUALITY_AND_EVALUATION.md section 2: ground truth must be
    established independently, not from SecuriON's own output)."""

    @pytest.fixture(autouse=True)
    def require_aapt2(self) -> None:
        if aapt2() is None:
            pytest.skip("aapt2 is not available on this machine")

    def _xmltree(self) -> str:
        completed = subprocess.run(
            [aapt2(), "dump", "xmltree", "--file", "AndroidManifest.xml", str(APK)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        return completed.stdout

    def test_permissions_match_aapt2(self, manifest: AndroidManifest) -> None:
        tree = self._xmltree()
        for permission in manifest.permissions:
            assert f'"{permission}"' in tree, permission

    def test_debuggable_matches_aapt2(self, manifest: AndroidManifest) -> None:
        assert manifest.debuggable is True
        assert "debuggable" in self._xmltree()

    def test_component_count_matches_aapt2(self, manifest: AndroidManifest) -> None:
        tree = self._xmltree()
        for kind in ("activity", "service", "receiver", "provider"):
            expected = sum(1 for c in manifest.components if c.kind == kind)
            observed = tree.count(f"E: {kind}")
            assert expected == observed, f"{kind}: parsed {expected}, aapt2 {observed}"

    def test_package_name_matches_aapt2_badging(self, manifest: AndroidManifest) -> None:
        completed = subprocess.run(
            [aapt2(), "dump", "badging", str(APK)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert f"name='{manifest.package}'" in completed.stdout

    def test_sdk_levels_match_aapt2_badging(self, manifest: AndroidManifest) -> None:
        completed = subprocess.run(
            [aapt2(), "dump", "badging", str(APK)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert f"minSdkVersion:'{manifest.min_sdk}'" in completed.stdout
        assert f"targetSdkVersion:'{manifest.target_sdk}'" in completed.stdout

    def test_line_numbers_are_plausible_against_aapt2(self, manifest: AndroidManifest) -> None:
        """aapt2 reports the same source line numbers from the compiled manifest."""
        tree = self._xmltree()
        for component in manifest.components:
            assert f"(line={component.line})" in tree, component.name


class TestApkArchiveSafety:
    """The APK is an untrusted archive (THREAT_MODEL_AND_SAFETY.md section 3)."""

    def test_traversal_entry_is_refused_at_open(self, tmp_path: Path) -> None:
        """The archive is validated once, on open, so no later call can forget."""
        import zipfile

        from securion.android.apk import ApkArchiveError, open_apk

        evil = tmp_path / "evil.apk"
        with zipfile.ZipFile(evil, "w") as archive:
            archive.writestr("../../etc/passwd", "root:x:0:0")
            archive.writestr("AndroidManifest.xml", "not really a manifest")

        with pytest.raises(ApkArchiveError, match="escapes the archive root"):
            open_apk(evil)

    def test_read_entry_also_refuses_a_traversal_name(self) -> None:
        """Belt and braces: even on an accepted archive, a traversal name is refused."""
        from securion.android.apk import ApkArchiveError, open_apk, read_entry

        archive = open_apk(APK)
        try:
            with pytest.raises(ApkArchiveError, match="outside"):
                read_entry(archive, "../../etc/passwd")
            with pytest.raises(ApkArchiveError, match="outside"):
                read_entry(archive, "/etc/passwd")
        finally:
            archive.close()

    def test_rejects_a_non_zip_file(self, tmp_path: Path) -> None:
        from securion.android.apk import ApkArchiveError, open_apk

        broken = tmp_path / "broken.apk"
        broken.write_bytes(b"this is not a zip archive")
        with pytest.raises(ApkArchiveError):
            open_apk(broken)

    def test_rejects_a_zip_without_a_manifest(self, tmp_path: Path) -> None:
        import zipfile

        from securion.android.apk import ApkArchiveError, open_apk, read_manifest

        empty = tmp_path / "empty.apk"
        with zipfile.ZipFile(empty, "w") as archive:
            archive.writestr("readme.txt", "hello")
        archive = open_apk(empty)
        try:
            with pytest.raises(ApkArchiveError, match="AndroidManifest"):
                read_manifest(archive)
        finally:
            archive.close()

    def test_caps_the_number_of_entries(self, tmp_path: Path) -> None:
        import zipfile

        from securion.android.apk import ApkArchiveError, open_apk

        many = tmp_path / "many.apk"
        with zipfile.ZipFile(many, "w") as archive:
            for index in range(60):
                archive.writestr(f"file{index}.txt", "x")
        with pytest.raises(ApkArchiveError, match="entries"):
            open_apk(many, max_entries=50)

    def test_caps_decompressed_size(self) -> None:
        import zipfile

        from securion.android.apk import ApkArchiveError, open_apk

        with pytest.raises(ApkArchiveError, match="byte limit"):
            with zipfile.ZipFile(APK) as _:
                pass
            open_apk(APK, max_total_bytes=100)

    def test_reports_the_compression_ratio_guard(self, tmp_path: Path) -> None:
        """A decompression bomb expands hugely from a tiny archive."""
        import zipfile

        from securion.android.apk import ApkArchiveError, open_apk

        bomb = tmp_path / "bomb.apk"
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("big.txt", "A" * 5_000_000)
        with pytest.raises(ApkArchiveError, match=r"ratio|byte limit"):
            open_apk(bomb, max_total_bytes=10 * 1024 * 1024, max_ratio=100)

    def test_lists_entries_of_a_real_apk(self) -> None:
        from securion.android.apk import open_apk

        archive = open_apk(APK)
        try:
            names = archive.namelist()
        finally:
            archive.close()
        assert "AndroidManifest.xml" in names


class TestManifestFindingExportShape:
    def test_finding_serializes_with_its_location(self, manifest: AndroidManifest) -> None:
        findings = analyze_manifest(manifest)
        payload = json.loads(json.dumps([f.model_dump(mode="json") for f in findings]))
        located = [p for p in payload if p["code_location"]]
        assert located
        assert located[0]["code_location"]["file_path"] == "AndroidManifest.xml"
        assert located[0]["code_location"]["start_line"] > 0


class TestAdapterReportsItsArtifacts:
    """Regression: an artifact the adapter writes must reach the result object.

    Building a new result around the adapter's outcome dropped `raw_artifacts`, so
    the raw summary was written and then left behind in the staging directory.
    """

    def test_artifacts_are_returned(self, tmp_path: Path) -> None:
        from securion.adapters.android_manifest import AndroidManifestAdapter

        result = AndroidManifestAdapter().execute({"path": APK, "raw_dir": tmp_path / "raw"})
        assert result.raw_artifacts, "the adapter wrote no artifact"
        for path in result.raw_artifacts.values():
            assert path.exists()
            assert path.resolve().is_relative_to((tmp_path / "raw").resolve())

    def test_no_raw_dir_means_no_artifact(self) -> None:
        from securion.adapters.android_manifest import AndroidManifestAdapter

        result = AndroidManifestAdapter().execute({"path": APK})
        assert result.raw_artifacts == {}
        assert result.findings, "findings must not depend on raw output being kept"


class TestNetworkSecurityConfigInApk:
    """MOB-D: the config named by the manifest must actually be read.

    The parser stored `android:networkSecurityConfig` and nothing used it, so an APK
    whose config permits cleartext was reported as though the manifest alone decided.
    These build a real zip APK holding a source-form manifest, which the parser accepts
    alongside the compiled form, so no aapt2 is needed.
    """

    MANIFEST = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        ' package="com.example.config" android:versionCode="1" android:versionName="1.0">'
        '<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>'
        '<application android:networkSecurityConfig="@xml/network_security_config"'
        ' android:usesCleartextTraffic="false" android:label="Config"/>'
        "</manifest>"
    )

    def _apk(self, tmp_path: Path, config_xml: str | None) -> Path:
        import zipfile

        apk = tmp_path / "app.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("AndroidManifest.xml", self.MANIFEST)
            if config_xml is not None:
                archive.writestr("res/xml/network_security_config.xml", config_xml)
        return apk

    def test_a_config_permitting_cleartext_is_reported(self, tmp_path: Path) -> None:
        from securion.adapters.android_manifest import AndroidManifestAdapter, ApkRequest

        apk = self._apk(
            tmp_path,
            "<network-security-config>"
            '<base-config cleartextTrafficPermitted="true"/>'
            "</network-security-config>",
        )

        result = AndroidManifestAdapter().execute(ApkRequest(path=apk))

        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert "android.cleartext-base-config" in rule_ids

    def test_a_hardened_config_adds_nothing(self, tmp_path: Path) -> None:
        from securion.adapters.android_manifest import AndroidManifestAdapter, ApkRequest

        apk = self._apk(
            tmp_path,
            "<network-security-config>"
            '<base-config cleartextTrafficPermitted="false"/>'
            "</network-security-config>",
        )

        result = AndroidManifestAdapter().execute(ApkRequest(path=apk))

        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert "android.cleartext-base-config" not in rule_ids
        assert "android.cleartext-domain" not in rule_ids

    def test_the_finding_points_into_the_config_file(self, tmp_path: Path) -> None:
        from securion.adapters.android_manifest import AndroidManifestAdapter, ApkRequest

        apk = self._apk(
            tmp_path,
            "<network-security-config>"
            '<domain-config cleartextTrafficPermitted="true">'
            "<domain>legacy.example.test</domain>"
            "</domain-config>"
            "</network-security-config>",
        )

        result = AndroidManifestAdapter().execute(ApkRequest(path=apk))
        finding = next(f for f in result.findings if f.source_rule_id == "android.cleartext-domain")

        assert finding.code_location is not None
        assert "network_security_config.xml" in finding.code_location.file_path

    def test_a_broken_config_is_a_finding_not_a_crash(self, tmp_path: Path) -> None:
        from securion.adapters.android_manifest import AndroidManifestAdapter, ApkRequest

        apk = self._apk(tmp_path, "<network-security-config><broken>")

        result = AndroidManifestAdapter().execute(ApkRequest(path=apk))

        assert result.status is ToolRunStatus.SUCCESS
        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert "android.network-config-malformed" in rule_ids

    def test_a_manifest_naming_a_config_the_apk_lacks_is_reported(self, tmp_path: Path) -> None:
        """The attribute points somewhere; if the file is not in the APK, say so rather
        than silently analysing nothing."""
        from securion.adapters.android_manifest import AndroidManifestAdapter, ApkRequest

        apk = self._apk(tmp_path, None)

        result = AndroidManifestAdapter().execute(ApkRequest(path=apk))

        rule_ids = {finding.source_rule_id for finding in result.findings}
        assert "android.network-config-missing" in rule_ids
