"""MOB-I: dependency inventory from Gradle files.

These are static facts a build file states, and several of them are real supply-chain
problems:

- a dynamic version (`1.+`, `latest.release`) makes a build irreproducible and lets a
  compromised repository version silently enter;
- a `SNAPSHOT` dependency is a moving target that is not meant for release;
- a cleartext `maven { url "http://..." }` repository lets anyone on the path serve a
  different artifact than the one published;
- `jcenter()` was shut down, so it is an unmaintained repository.

What is **not** attempted here: matching a version against known vulnerabilities. That
needs a lookup, which needs consent, and a bundled list would be stale the day it
shipped. The inventory this produces is what an advisory lookup would consume.
"""

from __future__ import annotations

from securion.android.gradle import (
    DependencyFinding,
    parse_gradle_dependencies,
)

GRADLE = """
plugins { id 'com.android.application' }

repositories {
    google()
    mavenCentral()
    jcenter()
    maven { url "http://internal.example.test/repo" }
}

dependencies {
    implementation 'androidx.appcompat:appcompat:1.6.1'
    implementation 'com.squareup.okhttp3:okhttp:4.9.0'
    implementation 'com.example:dynamic:1.+'
    implementation 'com.example:latest:latest.release'
    implementation 'com.example:snapshot:2.0.0-SNAPSHOT'
    testImplementation 'junit:junit:4.13.2'
    androidTestImplementation 'androidx.test:runner:1.5.2'
}
"""

GROOVY_NO_REPOS = """
dependencies {
    implementation 'com.example:plain:1.0.0'
}
"""

KOTLIN_DSL = """
plugins { id("com.android.application") }

repositories {
    google()
    mavenCentral()
}

dependencies {
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("com.example:dynamic:1.+")
}
"""

TOML_CATALOG = """
[versions]
appcompat = "1.6.1"
okhttp = "4.9.0"

[libraries]
androidx-appcompat = { group = "androidx.appcompat", name = "appcompat", version.ref = "appcompat" }
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
dynamic = { module = "com.example:dynamic", version = "1.+" }
"""


class TestParsing:
    def test_groovy_dependencies_are_read(self) -> None:
        inventory = parse_gradle_dependencies(GRADLE)

        coordinates = {dep.coordinate for dep in inventory.dependencies}
        assert "androidx.appcompat:appcompat" in coordinates
        assert "com.squareup.okhttp3:okhttp" in coordinates

    def test_versions_are_captured(self) -> None:
        inventory = parse_gradle_dependencies(GRADLE)
        okhttp = next(d for d in inventory.dependencies if d.name == "okhttp")

        assert okhttp.version == "4.9.0"

    def test_configurations_are_recorded(self) -> None:
        inventory = parse_gradle_dependencies(GRADLE)
        junit = next(d for d in inventory.dependencies if d.name == "junit")

        assert junit.configuration in {"testImplementation", "androidTestImplementation"}

    def test_a_file_without_repositories_is_still_parsed(self) -> None:
        assert len(parse_gradle_dependencies(GROOVY_NO_REPOS).dependencies) == 1

    def test_the_kotlin_dsl_form_is_read(self) -> None:
        inventory = parse_gradle_dependencies(KOTLIN_DSL)

        coordinates = {dep.coordinate for dep in inventory.dependencies}
        assert "androidx.core:core-ktx" in coordinates

    def test_a_version_catalog_is_read(self) -> None:
        inventory = parse_gradle_dependencies(TOML_CATALOG, filename="libs.versions.toml")

        coordinates = {dep.coordinate for dep in inventory.dependencies}
        assert "androidx.appcompat:appcompat" in coordinates
        assert "com.squareup.okhttp3:okhttp" in coordinates

    def test_an_empty_file_yields_an_empty_inventory(self) -> None:
        inventory = parse_gradle_dependencies("")

        assert inventory.dependencies == []


class TestSupplyChainFindings:
    def test_a_dynamic_version_is_reported(self) -> None:
        ids = {finding.rule_id for finding in parse_gradle_dependencies(GRADLE).findings}

        assert "android.gradle-dynamic-version" in ids

    def test_a_snapshot_is_reported(self) -> None:
        ids = {finding.rule_id for finding in parse_gradle_dependencies(GRADLE).findings}

        assert "android.gradle-snapshot-dependency" in ids

    def test_a_cleartext_repository_is_reported(self) -> None:
        finding = next(
            f
            for f in parse_gradle_dependencies(GRADLE).findings
            if f.rule_id == "android.gradle-insecure-repository"
        )

        assert "internal.example.test" in finding.detail
        assert finding.severity.value in {"high", "critical"}

    def test_a_shut_down_repository_is_reported(self) -> None:
        ids = {finding.rule_id for finding in parse_gradle_dependencies(GRADLE).findings}

        assert "android.gradle-unmaintained-repository" in ids

    def test_a_clean_build_file_produces_nothing(self) -> None:
        clean = """
        repositories { google(); mavenCentral() }
        dependencies {
            implementation("androidx.core:core-ktx:1.12.0")
        }
        """

        assert parse_gradle_dependencies(clean).findings == []

    def test_the_kotlin_fixture_still_reports_its_dynamic_version(self) -> None:
        ids = {finding.rule_id for finding in parse_gradle_dependencies(KOTLIN_DSL).findings}

        assert ids == {"android.gradle-dynamic-version"}

    def test_google_and_maven_central_are_not_reported(self) -> None:
        """The common, correct repositories must not be flagged."""
        ids = {finding.rule_id for finding in parse_gradle_dependencies(GRADLE).findings}

        insecure = next(
            f
            for f in parse_gradle_dependencies(GRADLE).findings
            if f.rule_id == "android.gradle-insecure-repository"
        )
        assert "google()" not in insecure.detail
        assert "mavenCentral" not in insecure.detail
        assert ids  # the fixture does produce findings, so this test means something

    def test_every_finding_carries_a_recommendation(self) -> None:
        findings = parse_gradle_dependencies(GRADLE).findings

        assert findings
        for finding in findings:
            assert finding.recommendation
            assert finding.detail


class TestInventoryShape:
    def test_the_inventory_is_serialisable(self) -> None:
        payload = parse_gradle_dependencies(GRADLE).to_dict()

        assert payload["dependency_count"] >= 6
        assert isinstance(payload["dependencies"], list)
        assert isinstance(payload["findings"], list)

    def test_dependencies_are_deduplicated(self) -> None:
        duplicated = """
        dependencies {
            implementation 'com.example:a:1.0.0'
            implementation 'com.example:a:1.0.0'
        }
        """

        inventory = parse_gradle_dependencies(duplicated)

        assert len(inventory.dependencies) == 1

    def test_findings_convert_to_model_findings(self) -> None:
        finding: DependencyFinding = next(
            f
            for f in parse_gradle_dependencies(GRADLE).findings
            if f.rule_id == "android.gradle-dynamic-version"
        )
        model = finding.to_finding(asset_id="app!build.gradle", file_path="app/build.gradle")

        assert model.source_rule_id == "android.gradle-dynamic-version"
        assert model.code_location is not None
        assert model.code_location.file_path == "app/build.gradle"
        assert model.category
