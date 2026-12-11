"""Redaction tests (docs/THREAT_MODEL_AND_SAFETY.md section 5, QUALITY_AND_EVALUATION section 6)."""

from __future__ import annotations

import logging

import pytest

from securion.evidence.redact import Redactor, install_redaction_filter

FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_AWS_KEY = "<removed-from-history>"
FAKE_SLACK = "<removed-from-history>"
FAKE_PRIVATE_KEY = (
    "<pem-header-removed>\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n"
    "-----END RSA PRIVATE KEY-----"
)


@pytest.fixture
def redactor() -> Redactor:
    return Redactor()


class TestSecretPatterns:
    @pytest.mark.parametrize(
        "secret",
        [
            FAKE_GITHUB_TOKEN,
            FAKE_AWS_KEY,
            FAKE_SLACK,
            "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
        ],
    )
    def test_known_token_formats_are_masked(self, redactor: Redactor, secret: str) -> None:
        out = redactor.redact_text(f"found token {secret} in config")
        assert secret not in out
        assert "[REDACTED]" in out

    def test_private_key_block_is_masked(self, redactor: Redactor) -> None:
        out = redactor.redact_text(f"file contains\n{FAKE_PRIVATE_KEY}\ndone")
        assert "MIIEowIBAAKCAQEA" not in out

    def test_authorization_header_value_masked(self, redactor: Redactor) -> None:
        out = redactor.redact_text("Authorization: Bearer abc123def456ghi789")
        assert "abc123def456ghi789" not in out

    def test_set_cookie_value_masked(self, redactor: Redactor) -> None:
        out = redactor.redact_text("Set-Cookie: session=abc123def456ghi789; HttpOnly")
        assert "abc123def456ghi789" not in out

    def test_password_assignment_masked(self, redactor: Redactor) -> None:
        out = redactor.redact_text("password = 'hunter2hunter2'")
        assert "hunter2hunter2" not in out

    def test_url_basic_auth_masked(self, redactor: Redactor) -> None:
        out = redactor.redact_text("connecting to https://admin:s3cr3tp4ss@internal.test/api")
        assert "s3cr3tp4ss" not in out

    def test_clean_text_unchanged(self, redactor: Redactor) -> None:
        text = "SQL injection found in src/controllers/user.py line 42"
        assert redactor.redact_text(text) == text

    def test_ordinary_uppercase_word_not_masked(self, redactor: Redactor) -> None:
        """Avoid the classic AWS-key regex false positive on ordinary text."""
        text = "THIS_IS_A_NORMAL_CONSTANT_NAME"
        assert redactor.redact_text(text) == text


class TestRedactionMapping:
    def test_headers_dict_is_field_masked(self, redactor: Redactor) -> None:
        out = redactor.redact_mapping(
            {
                "Authorization": "Bearer abc123def456",
                "Cookie": "session=zzz",
                "Accept": "application/json",
            }
        )
        assert out["Authorization"] == "[REDACTED]"
        assert out["Cookie"] == "[REDACTED]"
        assert out["Accept"] == "application/json"

    def test_key_matching_is_case_insensitive(self, redactor: Redactor) -> None:
        out = redactor.redact_mapping({"X-Api-Key": "abcd1234"})
        assert out["X-Api-Key"] == "[REDACTED]"

    def test_nested_structures_are_walked(self, redactor: Redactor) -> None:
        out = redactor.redact_mapping(
            {"request": {"headers": {"Authorization": "Bearer xyz123"}, "url": "/a"}}
        )
        assert out["request"]["headers"]["Authorization"] == "[REDACTED]"
        assert out["request"]["url"] == "/a"

    def test_original_mapping_not_mutated(self, redactor: Redactor) -> None:
        original = {"Authorization": "Bearer xyz123"}
        redactor.redact_mapping(original)
        assert original["Authorization"] == "Bearer xyz123"


class TestRedactorRecordsWhatItHid:
    def test_redactions_list_names_fields_only(self, redactor: Redactor) -> None:
        redactor.redact_mapping({"Authorization": "Bearer xyz123"})
        assert redactor.redactions == ["Authorization"]
        assert "xyz123" not in repr(redactor.redactions)


class TestLoggingFilter:
    def test_handler_output_is_redacted(
        self, redactor: Redactor, caplog: pytest.LogCaptureFixture
    ) -> None:
        logger = logging.getLogger("securion.test.redaction")
        logger.handlers.clear()
        handler = logging.StreamHandler()
        handler.addFilter(install_redaction_filter(redactor))
        logger.addHandler(handler)
        logger.propagate = False

        records: list[str] = []
        handler.emit = lambda record: records.append(record.getMessage())  # type: ignore[method-assign]

        logger.setLevel(logging.INFO)
        logger.info("token=%s", FAKE_GITHUB_TOKEN)

        assert records, "log record was not emitted"
        assert FAKE_GITHUB_TOKEN not in records[0]
