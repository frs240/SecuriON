"""Secrets adapter tests (SECURITY_TEST_MATRIX.md 5.4).

SecuriON's own scanner rather than a wrapped binary: the blueprint lists Gitleaks
as a *candidate*, and a dedicated process would add a dependency for detection
logic this project already needs for redaction. See ADR-016.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.fixtures.fake_credentials import FAKE_AWS_KEY as FAKE_AWS
from tests.fixtures.fake_credentials import FAKE_GITHUB_TOKEN as FAKE_GITHUB
from tests.fixtures.fake_credentials import FAKE_PRIVATE_KEY as PRIVATE_KEY
from tests.fixtures.fake_credentials import FAKE_SLACK_TOKEN as FAKE_SLACK
from tests.fixtures.fake_credentials import FAKE_STRIPE_KEY as FAKE_STRIPE

from securion.adapters.base import AdapterCapability
from securion.adapters.secrets import SecretsAdapter, SecretsRequest
from securion.models import Severity, ToolRunStatus, ValidationStatus


@pytest.fixture
def adapter() -> SecretsAdapter:
    return SecretsAdapter()


def make_tree(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


class TestDescriptor:
    def test_declares_secrets_capability(self, adapter: SecretsAdapter) -> None:
        assert AdapterCapability.SECRETS in adapter.describe().capabilities

    def test_is_local_and_passive(self, adapter: SecretsAdapter) -> None:
        d = adapter.describe()
        assert d.requires_network is False
        assert d.active is False

    def test_has_no_external_executable(self, adapter: SecretsAdapter) -> None:
        """A pure-Python scanner: nothing to install, so it is always available."""
        assert adapter.describe().executable_names == ()


class TestAvailability:
    def test_is_always_available(self, adapter: SecretsAdapter) -> None:
        availability = adapter.check_availability()
        assert availability.is_available is True

    def test_reports_its_own_version(self, adapter: SecretsAdapter) -> None:
        assert adapter.check_availability().version


class TestDetection:
    @pytest.mark.parametrize(
        "secret",
        [FAKE_GITHUB, FAKE_AWS, FAKE_SLACK, FAKE_STRIPE],
    )
    def test_detects_known_token_formats(
        self, adapter: SecretsAdapter, tmp_path: Path, secret: str
    ) -> None:
        root = make_tree(tmp_path, {"config/settings.py": f'API_KEY = "{secret}"\n'})
        result = adapter.execute(SecretsRequest(path=root))
        assert result.status is ToolRunStatus.SUCCESS
        assert result.findings, f"missed {secret[:12]}..."

    def test_detects_private_key_block(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(tmp_path, {"keys/server.pem": PRIVATE_KEY})
        result = adapter.execute(SecretsRequest(path=root))
        assert any(
            "private" in f.title.lower() or "key" in f.title.lower() for f in result.findings
        )

    def test_reports_file_and_line(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(
            tmp_path,
            {"src/app.py": 'x = 1\ny = 2\nTOKEN = "' + FAKE_GITHUB + '"\n'},
        )
        finding = adapter.execute(SecretsRequest(path=root)).findings[0]
        loc = finding.code_location
        assert loc is not None
        assert loc.file_path == "src/app.py"
        assert loc.start_line == 3

    def test_clean_project_yields_no_findings(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(
            tmp_path,
            {
                "src/app.py": "import os\nTOKEN = os.environ['APP_TOKEN']\n",
                "README.md": "Set APP_TOKEN before running.\n",
            },
        )
        assert adapter.execute(SecretsRequest(path=root)).findings == []

    def test_placeholder_value_is_not_reported(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        """A documented placeholder is not a leaked credential."""
        root = make_tree(tmp_path, {"src/app.py": 'API_KEY = "YOUR_API_KEY_HERE"\n'})
        assert adapter.execute(SecretsRequest(path=root)).findings == []

    def test_env_var_reference_is_not_reported(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"settings.py": 'TOKEN = os.getenv("TOKEN")\n'})
        assert adapter.execute(SecretsRequest(path=root)).findings == []

    def test_credential_keyword_inside_a_screaming_case_name_is_reported(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        """`DATABASE_PASSWORD` is a credential assignment, not a word boundary miss.

        `\\b` cannot match between `_` and `P` — both are word characters — so the
        keyword must be allowed to sit inside an identifier.
        """
        root = make_tree(tmp_path, {"settings.py": 'DATABASE_PASSWORD = "correct-horse-battery"\n'})
        findings = adapter.execute(SecretsRequest(path=root)).findings

        assert [f.source_rule_id for f in findings] == ["securion.secret.generic-credential"]

    def test_camel_case_credential_name_is_reported(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"settings.py": 'clientSecret = "abc12345xyz"\n'})
        findings = adapter.execute(SecretsRequest(path=root)).findings

        assert [f.source_rule_id for f in findings] == ["securion.secret.generic-credential"]

    def test_keyword_must_not_match_a_longer_unrelated_word(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        """`secretive` is not a credential keyword; a bare substring match would say it is."""
        root = make_tree(tmp_path, {"notes.py": 'secretive = "nothing-to-see-here"\n'})
        assert adapter.execute(SecretsRequest(path=root)).findings == []


class TestSecretValueIsNeverExposed:
    """The whole point: report that a secret exists, never what it is."""

    def test_finding_never_contains_the_secret(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        result = adapter.execute(SecretsRequest(path=root))
        blob = " ".join(
            f"{f.title} {f.description} {f.impact} {f.recommendation} {f.location} "
            f"{f.asset_id} {f.code_location.file_path if f.code_location else ''}"
            for f in result.findings
        )
        assert FAKE_GITHUB not in blob

    def test_evidence_never_contains_the_secret(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_AWS}"\n'})
        result = adapter.execute(SecretsRequest(path=root))
        text = " ".join(f"{e.summary} {e.artifact_path or ''}" for e in result.evidence)
        assert FAKE_AWS not in text

    def test_evidence_is_marked_sensitive(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        result = adapter.execute(SecretsRequest(path=root))
        assert result.evidence
        assert all(e.sensitive for e in result.evidence)
        assert all(not e.exportable for e in result.evidence)

    def test_evidence_records_what_was_redacted(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        result = adapter.execute(SecretsRequest(path=root))
        assert any(e.redactions for e in result.evidence)

    def test_raw_artifacts_are_not_written_by_default(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        """A raw dump of a secrets scan would itself be a secret store."""
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        result = adapter.execute(SecretsRequest(path=root, raw_dir=tmp_path / "raw"))
        assert result.raw_artifacts == {}


class TestFindingShape:
    def test_severity_is_high_or_critical(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        finding = adapter.execute(SecretsRequest(path=root)).findings[0]
        assert finding.severity in {Severity.HIGH, Severity.CRITICAL}

    def test_private_key_is_more_severe_than_a_token(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n', "k.pem": PRIVATE_KEY})
        findings = adapter.execute(SecretsRequest(path=root)).findings
        by_rule = {f.source_rule_id: f for f in findings}
        assert by_rule["securion.secret.private-key"].severity is Severity.CRITICAL
        assert by_rule["securion.secret.github-token"].severity is Severity.HIGH

    def test_validation_status_is_potential(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        """SecuriON never validates a credential against a live service."""
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        finding = adapter.execute(SecretsRequest(path=root)).findings[0]
        assert finding.validation_status is ValidationStatus.POTENTIAL

    def test_has_a_category_and_recommendation(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        finding = adapter.execute(SecretsRequest(path=root)).findings[0]
        assert finding.category == "secrets"
        assert finding.recommendation

    def test_cites_cwe_798(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        assert "CWE-798" in adapter.execute(SecretsRequest(path=root)).findings[0].cwe_ids

    def test_fingerprint_is_stable_across_runs(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        first = [f.fingerprint for f in adapter.execute(SecretsRequest(path=root)).findings]
        second = [f.fingerprint for f in adapter.execute(SecretsRequest(path=root)).findings]
        assert first == second


class TestTraversalAndLimits:
    def test_skips_ignored_directories(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(
            tmp_path,
            {
                ".git/objects/blob": f'K = "{FAKE_GITHUB}"\n',
                "node_modules/pkg/index.js": f'const k = "{FAKE_AWS}"\n',
                "src/clean.py": "x = 1\n",
            },
        )
        assert adapter.execute(SecretsRequest(path=root)).findings == []

    def test_skips_binary_files(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        (root / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + FAKE_GITHUB.encode())
        assert adapter.execute(SecretsRequest(path=root)).findings == []

    def test_respects_the_file_size_limit(self, adapter: SecretsAdapter, tmp_path: Path) -> None:
        root = make_tree(tmp_path, {"big.py": "x = 1\n" * 200 + f'K = "{FAKE_GITHUB}"\n'})
        result = adapter.execute(SecretsRequest(path=root, max_file_bytes=100))
        assert result.findings == []
        assert result.skipped_files

    def test_reports_which_files_were_skipped(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"big.py": "x = 1\n" * 200, "small.py": "y = 1\n"})
        result = adapter.execute(SecretsRequest(path=root, max_file_bytes=50))
        assert "big.py" in " ".join(result.skipped_files)

    def test_missing_path_yields_not_run(self, adapter: SecretsAdapter) -> None:
        result = adapter.execute(SecretsRequest(path=Path("/definitely/not/here")))
        assert result.status is ToolRunStatus.NOT_RUN
        assert result.findings == []

    def test_does_not_follow_symlinks_out_of_the_tree(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text(f'K = "{FAKE_GITHUB}"\n', encoding="utf-8")
        root = make_tree(tmp_path, {"src/clean.py": "x = 1\n"})
        link = root / "link.py"
        try:
            link.symlink_to(outside / "secret.py")
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported in this environment")
        assert adapter.execute(SecretsRequest(path=root)).findings == []


class TestParse:
    def test_parse_accepts_a_mapping_or_typed_request(
        self, adapter: SecretsAdapter, tmp_path: Path
    ) -> None:
        root = make_tree(tmp_path, {"a.py": f'K = "{FAKE_GITHUB}"\n'})
        assert adapter.parse({"path": root})

    def test_parse_of_empty_payload_is_empty(self, adapter: SecretsAdapter) -> None:
        assert adapter.parse({"findings": []}) == []
