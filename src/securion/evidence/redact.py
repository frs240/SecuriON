"""Secret redaction (THREAT_MODEL_AND_SAFETY.md section 5).

Redaction runs on log records, tool command metadata, evidence summaries and
report input. It records *which fields* were hidden — never the values.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

MASK = "[REDACTED]"

#: Field names whose value is always hidden, compared after normalisation.
SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set_cookie",
        "x_api_key",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "secret",
        "client_secret",
        "private_key",
        "session",
        "session_id",
        "credentials",
    }
)

#: Value patterns applied to free text. Ordered longest-match-first where relevant.
_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    # Provider tokens with a recognisable prefix.
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    # Header-style assignments.
    re.compile(r"(?i)\b(authorization\s*:\s*)(?:bearer|basic|token)?\s*\S+"),
    re.compile(r"(?i)\b(set-cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)\b(cookie\s*:\s*)[^\r\n]+"),
    # key=value assignments for sensitive keys.
    re.compile(
        r"(?i)\b((?:api[._-]?key|apikey|access[._-]?token|refresh[._-]?token|secret|password|passwd|pwd|token)\s*[=:]\s*)"
        r"(['\"]?)[^\s'\";,]+\2"
    ),
    # Credentials embedded in a URL.
    re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^/\s:@]+:)([^@/\s]+)(@)"),
)


def _normalise_field_name(name: str) -> str:
    return name.strip().lower().replace("-", "_").replace(".", "_").replace(" ", "_")


class Redactor:
    """Hides secrets while keeping a record of what was hidden."""

    def __init__(self, extra_field_names: frozenset[str] | None = None) -> None:
        self._fields = SENSITIVE_FIELD_NAMES | (extra_field_names or frozenset())
        self._redactions: list[str] = []

    @property
    def redactions(self) -> list[str]:
        """Names of hidden fields/patterns. Never contains secret values."""
        return list(self._redactions)

    def _note(self, name: str) -> None:
        if name not in self._redactions:
            self._redactions.append(name)

    def redact_text(self, text: str) -> str:
        """Mask recognised secret values inside free text."""
        if not text:
            return text
        result = text
        for pattern in _VALUE_PATTERNS:

            def _sub(match: re.Match[str], _p: re.Pattern[str] = pattern) -> str:
                if _p.groups >= 2 and match.lastindex and match.lastindex >= 2:
                    # Keep the prefix and delimiter, mask only the secret part.
                    groups = match.groups()
                    if _p.pattern.startswith("(?i)\\b([a-z][a-z0-9+.\\-]*://"):
                        return f"{groups[0]}{MASK}{groups[2]}"
                    return f"{groups[0]}{MASK}"
                return MASK

            result = pattern.sub(_sub, result)
        if result != text:
            self._note("free_text")
        return result

    def redact_mapping(self, data: Mapping[str, Any]) -> dict[str, Any]:
        """Return a copy with sensitive fields and values masked."""
        return self._walk(dict(data), top_level=True)  # type: ignore[return-value]

    def _walk(self, value: Any, *, top_level: bool = False) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for key, item in value.items():
                if isinstance(key, str) and _normalise_field_name(key) in self._fields:
                    self._note(key)
                    out[key] = MASK
                else:
                    out[key] = self._walk(item)
            return out
        if isinstance(value, list):
            return [self._walk(item) for item in value]
        if isinstance(value, tuple):
            return [self._walk(item) for item in value]
        if isinstance(value, str):
            return self.redact_text(value)
        return value

    def redact_list(self, values: list[str]) -> list[str]:
        """Mask secrets inside each element of a command-argument list."""
        return [self.redact_text(v) for v in values]


class _RedactionFilter(logging.Filter):
    """Rewrites a log record's message so rendered output carries no secrets."""

    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self._redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            return True
        redacted = self._redactor.redact_text(rendered)
        record.msg = redacted
        record.args = ()
        return True


def install_redaction_filter(redactor: Redactor) -> logging.Filter:
    """Build a logging filter that redacts before a handler emits."""
    return _RedactionFilter(redactor)
