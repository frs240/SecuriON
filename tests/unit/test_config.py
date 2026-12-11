"""Configuration loading and validation tests (docs/CLI_AND_DATA_CONTRACTS.md section 7)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from securion.core.config import SecurionConfig, load_config


class TestDefaults:
    def test_defaults_are_safe(self, tmp_path: Path) -> None:
        cfg = SecurionConfig()
        assert cfg.default_profile == "passive"
        assert cfg.adapters_zap_enabled is False
        assert cfg.adapters_mobsf_enabled is False
        assert cfg.redact_evidence is True

    def test_data_dirs_are_absolute_paths(self) -> None:
        cfg = SecurionConfig()
        assert cfg.data_dir.is_absolute()
        assert cfg.evidence_dir.is_absolute()
        assert cfg.reports_dir.is_absolute()

    def test_default_profile_must_be_known(self) -> None:
        with pytest.raises(ValidationError):
            SecurionConfig(default_profile="turbo")  # type: ignore[arg-type]


class TestFileLoading:
    def test_missing_file_yields_defaults(self, tmp_path: Path) -> None:
        cfg = load_config(tmp_path / "absent.yaml")
        assert cfg.default_profile == "passive"

    def test_partial_file_overrides_only_given_keys(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("logging:\n  level: DEBUG\n", encoding="utf-8")
        cfg = load_config(path)
        assert cfg.logging_level == "DEBUG"
        assert cfg.default_profile == "passive"

    def test_invalid_yaml_rejected_with_path_context(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("logging: [unclosed\n", encoding="utf-8")
        with pytest.raises(ValueError, match=r"securion\.yaml"):
            load_config(path)

    def test_unknown_key_rejected(self, tmp_path: Path) -> None:
        """Typos in config must fail loudly, not be silently ignored."""
        path = tmp_path / "securion.yaml"
        path.write_text("logging_level_typo: DEBUG\n", encoding="utf-8")
        with pytest.raises(ValueError, match="logging_level_typo"):
            load_config(path)

    def test_non_mapping_root_rejected(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("- just\n- a\n- list\n", encoding="utf-8")
        with pytest.raises(ValueError):
            load_config(path)


class TestSecretsInConfig:
    def test_plaintext_token_in_config_rejected(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("zap:\n  api_key: SUPERSECRET123\n", encoding="utf-8")
        with pytest.raises(ValueError, match="plaintext"):
            load_config(path)

    def test_env_var_indirection_accepted(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text('zap:\n  api_key_env: "SECURION_ZAP_KEY"\n', encoding="utf-8")
        cfg = load_config(path)
        assert cfg.zap.api_key_env == "SECURION_ZAP_KEY"

    def test_absent_zap_section_keeps_disabled_default(self, tmp_path: Path) -> None:
        path = tmp_path / "securion.yaml"
        path.write_text("logging:\n  level: INFO\n", encoding="utf-8")
        assert load_config(path).zap.enabled is False
