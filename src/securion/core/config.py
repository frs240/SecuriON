"""Configuration loading and validation (CLI_AND_DATA_CONTRACTS.md section 7)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from platformdirs import user_data_path
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
ProfileName = Literal["static", "passive", "standard", "custom"]

_DEFAULT_DATA_DIR = user_data_path("securion", appauthor=False)

#: A value set directly on one of these keys means a credential was pasted into
#: the config file. Store it in the environment and use `<key>_env` instead.
_PLAINTEXT_SECRET_FIELDS = frozenset(
    {"api_key", "apikey", "token", "password", "passwd", "secret", "client_secret"}
)


class LoggingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: LogLevel = "INFO"
    redact: bool = True
    file: Path | None = None


class ZapConfig(BaseModel):
    """OWASP ZAP adapter settings. Inactive until the adapter ships (Phase 3)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    executable: Path | None = None
    api_url: str = "http://127.0.0.1:8080"
    api_key_env: str | None = None


class MobsfConfig(BaseModel):
    """MobSF adapter settings. Inactive until the adapter ships (Phase 4)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    api_url: str = "http://127.0.0.1:8000"
    api_key_env: str | None = None


class SecurionConfig(BaseModel):
    """Validated configuration with safe defaults. Unknown keys are rejected."""

    model_config = ConfigDict(extra="forbid")

    default_profile: ProfileName = "passive"
    data_dir: Path = _DEFAULT_DATA_DIR
    evidence_dir: Path = _DEFAULT_DATA_DIR / "evidence"
    reports_dir: Path = _DEFAULT_DATA_DIR / "reports"

    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    zap: ZapConfig = Field(default_factory=ZapConfig)
    mobsf: MobsfConfig = Field(default_factory=MobsfConfig)

    enabled_adapters: list[str] = Field(default_factory=list)
    redact_evidence: bool = True

    @field_validator("data_dir", "evidence_dir", "reports_dir", mode="after")
    @classmethod
    def _absolute(cls, value: Path) -> Path:
        return value.expanduser().resolve()

    @property
    def logging_level(self) -> LogLevel:
        return self.logging.level

    @property
    def adapters_zap_enabled(self) -> bool:
        return self.zap.enabled

    @property
    def adapters_mobsf_enabled(self) -> bool:
        return self.mobsf.enabled


def _reject_plaintext_secrets(node: Any, path: str = "") -> None:
    """Refuse a config file that embeds a credential directly."""
    if isinstance(node, dict):
        for key, value in node.items():
            where = f"{path}.{key}" if path else str(key)
            if (
                isinstance(key, str)
                and key.strip().lower() in _PLAINTEXT_SECRET_FIELDS
                and isinstance(value, str)
                and value.strip()
            ):
                raise ValueError(
                    f"plaintext secret detected at {where!r}: store credentials in an "
                    "environment variable and reference it with '<name>_env' instead"
                )
            _reject_plaintext_secrets(value, where)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _reject_plaintext_secrets(item, f"{path}[{index}]")


def load_config(path: Path | str | None = None) -> SecurionConfig:
    """Load configuration; default to safe values when no file exists."""
    if path is None:
        return SecurionConfig()

    config_path = Path(path)
    if not config_path.exists():
        return SecurionConfig()

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"{config_path}: invalid YAML: {exc}") from exc

    if raw is None:
        return SecurionConfig()
    if not isinstance(raw, dict):
        raise ValueError(f"{config_path}: config root must be a YAML mapping")

    _reject_plaintext_secrets(raw)

    try:
        return SecurionConfig(**raw)
    except ValidationError as exc:
        raise ValueError(f"{config_path}: invalid configuration\n{format_errors(exc)}") from exc


def format_errors(exc: ValidationError) -> str:
    """Render validation failures as actionable, location-prefixed lines."""
    return "\n".join(
        f"  - {'.'.join(str(part) for part in error['loc']) or '<root>'}: {error['msg']}"
        for error in exc.errors()
    )


def validate_config_file(path: Path | str) -> tuple[bool, str]:
    """Return ``(valid, message)`` for ``securion config validate``."""
    try:
        load_config(path)
    except ValueError as exc:
        return False, str(exc)
    return True, f"{path}: configuration is valid"


def resolve_secret(env_var: str | None) -> str | None:
    """Read a credential from the environment, never from the config file."""
    return os.environ.get(env_var) if env_var else None


__all__ = [
    "LoggingConfig",
    "MobsfConfig",
    "ProfileName",
    "SecurionConfig",
    "ZapConfig",
    "format_errors",
    "load_config",
    "resolve_secret",
    "validate_config_file",
]
