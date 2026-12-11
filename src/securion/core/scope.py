"""Scope model and policy gate — the central security boundary (PRD FR-03).

Every network adapter is meant to receive a :class:`PolicyGate`, not a raw HTTP
client, so out-of-scope requests are refused before they leave the process.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

#: Categories that SecuriON must never execute, even if a scope file lists them.
INTRINSICALLY_FORBIDDEN_CATEGORIES: frozenset[str] = frozenset(
    {
        "denial_of_service",
        "brute_force",
        "credential_stuffing",
        "destructive_actions",
        "data_exfiltration",
        "exploit_chaining",
        "persistence",
    }
)


class PolicyViolation(Exception):
    """Raised when an action would leave the authorized scope or profile."""


class BudgetExhausted(PolicyViolation):
    """The scope's request budget is spent. A subclass so existing
    ``PolicyViolation`` handling still catches it."""


class Profile(StrEnum):
    STATIC = "static"
    PASSIVE = "passive"
    STANDARD = "standard"
    CUSTOM = "custom"


class ScopeTarget(BaseModel):
    scheme: str
    host: str
    ports: list[int] = Field(default_factory=lambda: [443])
    path_prefixes: list[str] = Field(default_factory=lambda: ["/"])
    include_subdomains: bool = False

    @field_validator("scheme")
    @classmethod
    def _http_only(cls, value: str) -> str:
        scheme = value.strip().lower()
        if scheme not in {"http", "https"}:
            raise ValueError("scheme must be 'http' or 'https'")
        return scheme

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        host = value.strip().rstrip(".").lower()
        if not host:
            raise ValueError("host must not be empty")
        if any(c in host for c in " \t/\\@?#"):
            raise ValueError(f"invalid host syntax: {value!r}")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if "." not in host and host != "localhost":
                raise ValueError(f"invalid host syntax: {value!r}") from None
        return host

    @field_validator("ports")
    @classmethod
    def _valid_ports(cls, value: list[int]) -> list[int]:
        if not value:
            raise ValueError("at least one port is required")
        for port in value:
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port}")
        return sorted(set(value))

    @field_validator("path_prefixes")
    @classmethod
    def _valid_prefixes(cls, value: list[str]) -> list[str]:
        if not value:
            return ["/"]
        out: list[str] = []
        for prefix in value:
            if not prefix.startswith("/"):
                raise ValueError(f"path prefix must start with '/': {prefix!r}")
            out.append(prefix.rstrip("/") or "/")
        return out

    @property
    def default_port(self) -> int:
        return 443 if self.scheme == "https" else 80

    def matches_host(self, host: str) -> bool:
        """Suffix matching is anchored on a dot, so ``staging.example.test.attacker.com``
        cannot match ``staging.example.test``."""
        candidate = host.strip().rstrip(".").lower()
        return candidate == self.host or (
            self.include_subdomains and candidate.endswith("." + self.host)
        )


class Authorization(BaseModel):
    acknowledged: bool = False
    owner: str = ""
    purpose: str = ""
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def _require_tz(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("expires_at must include a timezone, e.g. 2026-12-31T23:59:00Z")
        return value.astimezone(UTC)

    def is_valid(self, now: datetime | None = None) -> tuple[bool, str]:
        if not self.acknowledged:
            return False, "authorization has not been acknowledged"
        if self.expires_at is None:
            return False, "authorization has no expiry"
        if self.expires_at <= (now or datetime.now(UTC)):
            return False, f"authorization expired at {self.expires_at.isoformat()}"
        return True, ""


class Exclusions(BaseModel):
    hosts: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)

    @field_validator("hosts")
    @classmethod
    def _lower(cls, value: list[str]) -> list[str]:
        return [h.strip().rstrip(".").lower() for h in value]


class Limits(BaseModel):
    """Conservative defaults: bounded, rate-limited, cancellable."""

    max_requests: int = Field(default=500, ge=1, le=100_000)
    max_concurrency: int = Field(default=2, ge=1, le=16)
    requests_per_second: float = Field(default=1.0, gt=0, le=50)
    max_duration_seconds: int = Field(default=900, ge=1, le=86_400)
    max_redirects: int = Field(default=3, ge=0, le=5)


class Scope(BaseModel):
    authorization: Authorization
    targets: list[ScopeTarget]
    exclusions: Exclusions = Field(default_factory=Exclusions)
    limits: Limits = Field(default_factory=Limits)
    allowed_categories: list[str] = Field(
        default_factory=lambda: ["passive_http", "headers", "tls"]
    )
    forbidden_categories: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if not self.targets:
            raise ValueError("scope must declare at least one target")

        forbidden = INTRINSICALLY_FORBIDDEN_CATEGORIES | {
            c.strip().lower() for c in self.forbidden_categories
        }
        overlap = [c for c in self.allowed_categories if c.strip().lower() in forbidden]
        if overlap:
            raise ValueError(
                f"allowed_categories contradicts forbidden categories: {', '.join(sorted(overlap))}"
            )

        excluded = set(self.exclusions.hosts)
        for target in self.targets:
            if target.host in excluded:
                raise ValueError(
                    f"target {target.host!r} is also listed in exclusions.hosts: "
                    "contradictory include/exclude rules"
                )
        return self

    @classmethod
    def from_yaml(cls, text: str) -> Self:
        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise ValueError("scope file must contain a YAML mapping at the top level")
        return cls.model_validate(loaded)

    @classmethod
    def from_file(cls, path: Path) -> Self:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot read scope file {path}: {exc}") from exc
        try:
            return cls.from_yaml(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"invalid YAML in {path}: {exc}") from exc


class PolicyGate:
    """Authorizes individual requests against a :class:`Scope`."""

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self._requests_made = 0
        #: Host of the most recently approved URL. The HTTP client pins its
        #: connection to what was approved here (DNS rebinding defence).
        self.last_approved_host: str | None = None

    @property
    def requests_made(self) -> int:
        return self._requests_made

    @property
    def budget_remaining(self) -> int:
        return max(0, self.scope.limits.max_requests - self._requests_made)

    def require_active_allowed(self) -> None:
        ok, reason = self.scope.authorization.is_valid()
        if not ok:
            raise PolicyViolation(f"active testing refused: {reason}")

    def require_network_allowed(self, profile: Profile) -> None:
        if profile is Profile.STATIC:
            raise PolicyViolation(
                "profile 'static' forbids target network activity; "
                "use 'passive' or 'standard' to send requests"
            )
        if profile is Profile.STANDARD:
            self.require_active_allowed()

    def check_url(self, url: str) -> bool:
        """Validate a URL and consume one unit of request budget.

        Raises :class:`PolicyViolation` if out of scope. A refused request does
        not consume budget, so a denial cannot exhaust the allowance.

        This is the single place budget is charged. A redirect target is validated
        with :meth:`check_redirect`, which must not charge again — the caller
        authorizes the hop once, when it issues that request.
        """
        self._authorize(url)
        if self._requests_made >= self.scope.limits.max_requests:
            raise BudgetExhausted(
                f"request budget exhausted ({self.scope.limits.max_requests} max_requests)"
            )
        self._requests_made += 1
        return True

    def _authorize(self, url: str) -> str:
        """Validate scope rules only. Returns the authorized host.

        Charging budget is the caller's job, so this can be reused for a redirect
        check without double-counting a single request.
        """
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        path = parts.path or "/"

        if not scheme or not host:
            raise PolicyViolation(f"malformed URL, cannot authorize: {url!r}")

        for excluded in self.scope.exclusions.hosts:
            if host == excluded or host.endswith("." + excluded):
                raise PolicyViolation(f"host {host!r} is excluded from scope")

        matched: ScopeTarget | None = None
        for target in self.scope.targets:
            if not target.matches_host(host):
                continue
            if target.scheme != scheme:
                raise PolicyViolation(
                    f"scheme {scheme!r} does not match authorized scheme {target.scheme!r}"
                )
            port = parts.port if parts.port is not None else target.default_port
            if port not in target.ports:
                raise PolicyViolation(f"port {port} is not in the authorized port list")
            if not self._path_allowed(path, target):
                raise PolicyViolation(f"path {path!r} is outside the authorized path prefixes")
            matched = target
            break

        if matched is None:
            raise PolicyViolation(f"host {host!r} is not in the authorized scope")

        for excluded_path in self.scope.exclusions.paths:
            normalised = excluded_path.rstrip("/") or "/"
            if path == normalised or path.startswith(normalised + "/"):
                raise PolicyViolation(f"path {path!r} is excluded from scope")

        self.last_approved_host = host
        return host

    def check_redirect(self, source: str, destination: str) -> bool:
        """Revalidate a redirect target's scope rules.

        Deliberately does not charge budget: the caller charges once when it issues
        the request for ``destination``. Charging here as well would make every
        redirect cost two units.
        """
        try:
            self._authorize(destination)
        except PolicyViolation as exc:
            raise PolicyViolation(
                f"redirect from {source!r} to {destination!r} blocked: {exc}"
            ) from exc
        return True

    @staticmethod
    def _path_allowed(path: str, target: ScopeTarget) -> bool:
        for prefix in target.path_prefixes:
            if prefix == "/":
                return True
            if path == prefix or path.startswith(prefix + "/"):
                return True
        return False

    def describe(self) -> dict[str, Any]:
        """Sanitised summary for the preflight/confirmation screen."""
        return {
            "targets": [
                {
                    "scheme": t.scheme,
                    "host": t.host,
                    "ports": t.ports,
                    "path_prefixes": t.path_prefixes,
                    "include_subdomains": t.include_subdomains,
                }
                for t in self.scope.targets
            ],
            "exclusions": {
                "hosts": self.scope.exclusions.hosts,
                "paths": self.scope.exclusions.paths,
            },
            "limits": self.scope.limits.model_dump(),
            "allowed_categories": self.scope.allowed_categories,
            "authorization": {
                "acknowledged": self.scope.authorization.acknowledged,
                "owner": self.scope.authorization.owner,
                "purpose": self.scope.authorization.purpose,
                "expires_at": (
                    self.scope.authorization.expires_at.isoformat()
                    if self.scope.authorization.expires_at
                    else None
                ),
            },
        }
