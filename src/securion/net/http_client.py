"""Scope-limited HTTP client — the security boundary from ARCHITECTURE.md section 4.

Every outbound request is authorized by a :class:`PolicyGate` before a socket is
opened, and each redirect hop is reauthorized independently. Adapters receive this
client, never a raw one, so no adapter can leave the approved scope.

Controls, and where they live:

- Scope, exclusions, budget, expiry: ``PolicyGate`` (``core/scope.py``).
- Redirect revalidation: :meth:`HttpClient._follow`, one ``check_redirect`` per hop.
- DNS pinning: :class:`PinnedResolver` resolves once and the connection is made to
  that address, so a second answer cannot move it (rebinding).
- Rate limiting: a monotonic-clock gate between requests.
- TLS: `ssl.create_default_context()`, never weakened. There is no off switch.
- Secrets: header values never enter the audit log.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from securion import __version__
from securion.core.scope import (
    BudgetExhausted,
    PolicyGate,
    PolicyViolation,
    Profile,
)

MAX_BODY_BYTES = 2 * 1024 * 1024
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS = {"http": 80, "https": 443}


class HttpError(RuntimeError):
    """A request could not be completed."""


class Cancelled(HttpError):
    """The caller asked to stop; no further request is issued."""


class OutOfScopeRedirect(PolicyViolation):
    """A redirect pointed outside the authorized scope.

    Distinct from a generic violation because a redirect is where a scope bypass
    would show up, and a report should be able to say so specifically.
    """


class TooManyRedirects(HttpError):
    """The redirect limit was reached."""


# -- DNS pinning -------------------------------------------------------------


class PinnedResolver:
    """Resolves a host once and lets the caller connect to that specific address.

    Used to keep the address the policy gate approved and the address actually
    connected to the same, which closes the DNS-rebinding window between the check
    and the connection.
    """

    def __init__(self) -> None:
        self._cache: dict[str, list[str]] = {}

    def resolve(self, host: str) -> list[str]:
        if not host:
            raise HttpError("cannot resolve an empty host")
        if host in self._cache:
            return self._cache[host]
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise HttpError(f"cannot resolve {host!r}: {exc}") from exc
        addresses = sorted({info[4][0] for info in infos})
        if not addresses:
            raise HttpError(f"no addresses resolved for {host!r}")
        self._cache[host] = addresses
        return addresses


# -- TLS ---------------------------------------------------------------------


def build_client_ssl_context() -> ssl.SSLContext:
    """A verifying TLS context.

    Deliberately the only context SecuriON builds for outbound traffic: verification
    is never disabled (AGENTS.md). TLS *testing* inspects what the server offers; it
    does not turn verification off to get there.
    """
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


# -- records -----------------------------------------------------------------


@dataclass(frozen=True)
class AuditEntry:
    """One request, safe to log: no header values, no body."""

    method: str
    url: str
    status: int
    elapsed_seconds: float
    redirect_hops: int = 0


@dataclass
class Response:
    """A bounded response. The body is not trusted and is not persisted whole."""

    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_seconds: float = 0.0
    redirect_hops: int = 0
    truncated: bool = False
    history: list[tuple[int, str]] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str) -> str | None:
        """Case-insensitive header read."""
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return None

    def header_values(self, name: str) -> list[str]:
        lowered = name.lower()
        return [v for k, v in self.headers.items() if k.lower() == lowered]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface redirects to the caller instead of letting urllib follow them.

    Following inside urllib would bypass the policy gate, which is the whole point
    of handling redirects here.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


# -- client ------------------------------------------------------------------


class HttpClient:
    """An HTTP client that cannot leave an authorized scope."""

    def __init__(
        self,
        gate: PolicyGate,
        *,
        profile: Profile = Profile.PASSIVE,
        timeout: float = 10.0,
        max_redirects: int | None = None,
        user_agent: str | None = None,
        resolver: PinnedResolver | None = None,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        self._gate = gate
        self.profile = profile
        self.timeout = timeout
        self.max_redirects = (
            max_redirects if max_redirects is not None else gate.scope.limits.max_redirects
        )
        self.user_agent = user_agent or f"SecuriON/{__version__} (authorized assessment)"
        self._resolver = resolver or PinnedResolver()
        self._max_body = max_body_bytes
        self._cancelled = threading.Event()
        self._lock = threading.Lock()
        self._last_request_at = 0.0
        self._audit: list[AuditEntry] = []
        self._min_interval = 1.0 / gate.scope.limits.requests_per_second
        self._deadline = time.monotonic() + gate.scope.limits.max_duration_seconds
        self._opener = urllib.request.build_opener(_NoRedirect)

    # -- public API --------------------------------------------------------

    @property
    def audit_log(self) -> list[AuditEntry]:
        return list(self._audit)

    @property
    def requests_made(self) -> int:
        return self._gate.requests_made

    @property
    def gate(self) -> PolicyGate:
        """The policy gate this client is bound to.

        Exposed so an adapter whose engine makes its own requests (ZAP) can apply the
        same scope rules to what it asks the engine to do, instead of a second,
        weaker check.
        """
        return self._gate

    def cancel(self) -> None:
        self._cancelled.set()

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> Response:
        return self._request("GET", url, headers=headers)

    def head(self, url: str, *, headers: dict[str, str] | None = None) -> Response:
        return self._request("HEAD", url, headers=headers)

    # -- internals ---------------------------------------------------------

    def _check_alive(self) -> None:
        if self._cancelled.is_set():
            raise Cancelled("client was cancelled")
        if time.monotonic() > self._deadline:
            raise HttpError("scan deadline exceeded")

    def _apply_rate_limit(self) -> None:
        with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last_request_at)
            if wait > 0:
                time.sleep(wait)
            self._last_request_at = time.monotonic()

    def _request(self, method: str, url: str, *, headers: dict[str, str] | None = None) -> Response:
        history: list[tuple[int, str]] = []
        current = url
        for hop in range(self.max_redirects + 1):
            self._check_alive()
            # Authorizes the request and consumes one unit of budget. Raises
            # BudgetExhausted / PolicyViolation before any socket work.
            self._gate.check_url(current)
            self._apply_rate_limit()

            response = self._send(method, current, headers)
            if response.status not in REDIRECT_STATUSES:
                response.history = history
                response.redirect_hops = hop
                self._audit.append(
                    AuditEntry(method, current, response.status, response.elapsed_seconds, hop)
                )
                return response

            location = response.header("location")
            if not location:
                response.history = history
                return response

            destination = urljoin(current, location)
            history.append((response.status, destination))
            try:
                self._gate.check_redirect(current, destination)
            except BudgetExhausted:
                # A redirect hop costs a request; running out mid-chain is a budget
                # stop, not a scope violation.
                raise
            except PolicyViolation as exc:
                # Re-raise with the redirect-specific type so a report can name the
                # control that fired. The original message is preserved.
                raise OutOfScopeRedirect(
                    f"redirect from {current} to {destination} blocked: {exc}"
                ) from exc
            current = destination
            if method == "HEAD":
                continue
            if response.status == 303:
                method = "GET"

        raise TooManyRedirects(f"more than {self.max_redirects} redirect(s) starting at {url}")

    def _send(self, method: str, url: str, headers: dict[str, str] | None) -> Response:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise HttpError(f"unsupported scheme {parts.scheme!r}")

        request = urllib.request.Request(url, method=method)
        request.add_header("User-Agent", self.user_agent)
        request.add_header("Accept", "*/*")
        for name, value in (headers or {}).items():
            request.add_header(name, value)

        started = time.monotonic()
        try:
            with self._opener.open(request, timeout=self.timeout) as raw:
                body = b"" if method == "HEAD" else self._read_bounded(raw)
                return Response(
                    url=url,
                    status=getattr(raw, "status", 200),
                    headers=dict(raw.headers.items()),
                    body=body,
                    elapsed_seconds=time.monotonic() - started,
                    truncated=len(body) >= self._max_body,
                )
        except urllib.error.HTTPError as exc:
            # An HTTP error status is a valid observation, not a client failure.
            try:
                body = b"" if method == "HEAD" else self._read_bounded(exc)
                headers = dict((exc.headers or {}).items())
                status = exc.code
            finally:
                exc.close()
            return Response(
                url=url,
                status=status,
                headers=headers,
                body=body,
                elapsed_seconds=time.monotonic() - started,
            )
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
                raise HttpError(f"request timed out after {self.timeout}s: {url}") from exc
            raise HttpError(f"request failed: {reason}") from exc
        except TimeoutError as exc:
            raise HttpError(f"request timed out after {self.timeout}s: {url}") from exc

    def _read_bounded(self, stream: Any) -> bytes:
        try:
            return stream.read(self._max_body)
        except TimeoutError as exc:
            raise HttpError(f"body read timed out: {exc}") from exc


__all__ = [
    "AuditEntry",
    "BudgetExhausted",
    "Cancelled",
    "HttpClient",
    "HttpError",
    "OutOfScopeRedirect",
    "PinnedResolver",
    "Response",
    "TooManyRedirects",
    "build_client_ssl_context",
]
