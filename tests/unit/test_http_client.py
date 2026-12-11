"""Scope-limited HTTP client tests (THREAT_MODEL_AND_SAFETY.md section 3).

Every property here is a control from the threat model: scope bypass via redirect,
DNS rebinding, request budgets, rate limits. They are tested against a real local
socket because the controls act on real connection behaviour.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.conftest import LocalServer, Route

from securion.core.scope import (
    PolicyGate,
    PolicyViolation,
    Profile,
    Scope,
    ScopeTarget,
)
from securion.net.http_client import (
    BudgetExhausted,
    HttpClient,
    HttpError,
    OutOfScopeRedirect,
    PinnedResolver,
    Response,
    TooManyRedirects,
)

FUTURE = "2099-12-31T23:59:00Z"


def build_scope(targets: list[ScopeTarget], **overrides: object) -> Scope:
    document: dict[str, object] = {
        "authorization": {
            "acknowledged": True,
            "owner": "Test",
            "purpose": "Local test",
            "expires_at": FUTURE,
        },
        "targets": [
            {
                "scheme": t.scheme,
                "host": t.host,
                "ports": t.ports,
                "path_prefixes": t.path_prefixes,
                "include_subdomains": t.include_subdomains,
            }
            for t in targets
        ],
    }
    document.update(overrides)
    return Scope.model_validate(document)


#: Options that belong to the client, not to the scope's limits.
_CLIENT_OPTIONS = frozenset({"timeout", "max_body_bytes", "resolver"})


def client_for(server: LocalServer, **options: object) -> HttpClient:
    """Build a client for the local test server.

    Keyword arguments are routed to whichever layer owns them: limits belong to the
    scope, the rest belong to the client. Mixing them was how an earlier version of
    this helper silently applied a timeout to the wrong object.
    """
    limits: dict[str, object] = {
        "max_requests": 100,
        "requests_per_second": 50,
        "max_duration_seconds": 60,
        "max_redirects": 3,
    }
    client_options: dict[str, object] = {}
    for key, value in options.items():
        if key in _CLIENT_OPTIONS:
            client_options[key] = value
        else:
            limits[key] = value

    scope = build_scope(
        [ScopeTarget(scheme="http", host="127.0.0.1", ports=[server.port], path_prefixes=["/"])],
        limits=limits,
    )
    return HttpClient(PolicyGate(scope), profile=Profile.PASSIVE, **client_options)  # type: ignore[arg-type]


class TestBasicRequests:
    def test_get_returns_status_and_body(self, http_server: LocalServer) -> None:
        http_server.state.route("/ok", Route(status=200, body="hello"))
        response = client_for(http_server).get(http_server.url("/ok"))

        assert isinstance(response, Response)
        assert response.status == 200
        assert response.text == "hello"

    def test_captures_response_headers(self, http_server: LocalServer) -> None:
        http_server.state.route(
            "/h", Route(status=200, headers={"X-Test-Header": "present", "Server": "test-server"})
        )
        response = client_for(http_server).get(http_server.url("/h"))
        assert response.header("x-test-header") == "present"
        assert response.header("X-Test-Header") == "present"

    def test_records_the_effective_url(self, http_server: LocalServer) -> None:
        http_server.state.route("/a", Route())
        response = client_for(http_server).get(http_server.url("/a"))
        assert response.url == http_server.url("/a")

    def test_sends_a_identifiable_user_agent(self, http_server: LocalServer) -> None:
        http_server.state.route("/ua", Route())
        client_for(http_server).get(http_server.url("/ua"))
        seen = http_server.state.headers_seen[-1]
        agent = next(v for k, v in seen.items() if k.lower() == "user-agent")
        assert "SecuriON" in agent

    def test_head_is_supported(self, http_server: LocalServer) -> None:
        http_server.state.route("/h2", Route())
        response = client_for(http_server).head(http_server.url("/h2"))
        assert response.status == 200


class TestScopeEnforcement:
    def test_refuses_an_out_of_scope_target(self, http_server: LocalServer) -> None:
        """The refusal message names the specific rule that fired."""
        client = client_for(http_server)
        with pytest.raises(PolicyViolation, match="port"):
            client.get("http://127.0.0.1:1/")

    def test_out_of_scope_request_never_reaches_the_socket(self, http_server: LocalServer) -> None:
        """Refusal must happen before a connection is attempted."""
        http_server.state.route("/never", Route())
        client = client_for(http_server, max_requests=10)
        with pytest.raises(PolicyViolation, match="port"):
            client.get(f"http://127.0.0.1:{http_server.port + 1}/never")
        assert http_server.state.requests == []

    def test_refuses_a_path_outside_the_prefix(self, http_server: LocalServer) -> None:
        scope = build_scope(
            [
                ScopeTarget(
                    scheme="http",
                    host="127.0.0.1",
                    ports=[http_server.port],
                    path_prefixes=["/allowed"],
                )
            ]
        )
        client = HttpClient(PolicyGate(scope), profile=Profile.PASSIVE)
        with pytest.raises(Exception, match="path"):
            client.get(http_server.url("/other"))

    def test_excluded_path_is_refused(self, http_server: LocalServer) -> None:
        scope = build_scope(
            [ScopeTarget(scheme="http", host="127.0.0.1", ports=[http_server.port])],
            exclusions={"paths": ["/admin"], "hosts": []},
        )
        client = HttpClient(PolicyGate(scope), profile=Profile.PASSIVE)
        with pytest.raises(Exception, match="exclud"):
            client.get(http_server.url("/admin/x"))


class TestRedirectRevalidation:
    def test_in_scope_redirect_followed(self, http_server: LocalServer) -> None:
        http_server.state.route("/start", Route(status=302, headers={"Location": "/end"}, body=""))
        http_server.state.route("/end", Route(status=200, body="arrived"))
        response = client_for(http_server).get(http_server.url("/start"))
        assert response.status == 200
        assert response.text == "arrived"

    def test_redirect_to_another_host_is_blocked(self, http_server: LocalServer) -> None:
        """The core scope-bypass control."""
        http_server.state.route(
            "/leak",
            Route(
                status=302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                body="",
            ),
        )
        with pytest.raises(OutOfScopeRedirect):
            client_for(http_server).get(http_server.url("/leak"))

    def test_redirect_out_of_scope_path_is_blocked(self, http_server: LocalServer) -> None:
        scope = build_scope(
            [
                ScopeTarget(
                    scheme="http",
                    host="127.0.0.1",
                    ports=[http_server.port],
                    path_prefixes=["/app"],
                )
            ]
        )
        http_server.state.route(
            "/app/a", Route(status=302, headers={"Location": "/admin"}, body="")
        )
        client = HttpClient(PolicyGate(scope), profile=Profile.PASSIVE)
        with pytest.raises(OutOfScopeRedirect):
            client.get(http_server.url("/app/a"))

    def test_redirect_loop_is_bounded(self, http_server: LocalServer) -> None:
        http_server.state.route("/r1", Route(status=302, headers={"Location": "/r2"}, body=""))
        http_server.state.route("/r2", Route(status=302, headers={"Location": "/r1"}, body=""))
        with pytest.raises(TooManyRedirects):
            client_for(http_server, max_redirects=3).get(http_server.url("/r1"))

    def test_redirect_budget_is_not_bypassed(self, http_server: LocalServer) -> None:
        """Each hop costs a request, so a redirect chain cannot outrun the budget."""
        for index in range(10):
            http_server.state.route(
                f"/c{index}",
                Route(status=302, headers={"Location": f"/c{index + 1}"}, body=""),
            )
        http_server.state.route("/c10", Route(status=200, body="end"))
        client = client_for(http_server, max_requests=4)
        with pytest.raises((BudgetExhausted, TooManyRedirects)):
            client.get(http_server.url("/c0"))

    def test_redirect_to_a_refused_scheme_is_blocked(self, http_server: LocalServer) -> None:
        http_server.state.route(
            "/tofile", Route(status=302, headers={"Location": "file:///etc/passwd"}, body="")
        )
        with pytest.raises((OutOfScopeRedirect, HttpError)):
            client_for(http_server).get(http_server.url("/tofile"))


class TestBudgetAndRate:
    def test_request_budget_is_enforced(self, http_server: LocalServer) -> None:
        http_server.state.route("/b", Route())
        client = client_for(http_server, max_requests=3)
        for _ in range(3):
            client.get(http_server.url("/b"))
        with pytest.raises(BudgetExhausted):
            client.get(http_server.url("/b"))

    def test_redirect_hop_costs_a_request(self, http_server: LocalServer) -> None:
        """One redirect + its destination is two requests, not one."""
        http_server.state.route("/s", Route(status=302, headers={"Location": "/t"}, body=""))
        http_server.state.route("/t", Route())
        client = client_for(http_server, max_requests=2)
        client.get(http_server.url("/s"))
        assert client.requests_made == 2
        with pytest.raises(BudgetExhausted):
            client.get(http_server.url("/t"))

    def test_rate_limit_spaces_requests(self, http_server: LocalServer) -> None:
        """A rate limit must actually slow the client, not be advisory."""
        http_server.state.route("/rate", Route())
        client = client_for(http_server, requests_per_second=5, max_requests=10)
        import time

        started = time.monotonic()
        for _ in range(3):
            client.get(http_server.url("/rate"))
        elapsed = time.monotonic() - started
        # 3 requests at 5/s cannot complete instantly.
        assert elapsed >= 0.3

    def test_max_requests_counter_is_exposed(self, http_server: LocalServer) -> None:
        http_server.state.route("/n", Route())
        client = client_for(http_server, max_requests=5)
        client.get(http_server.url("/n"))
        client.get(http_server.url("/n"))
        assert client.requests_made == 2


class TestTimeoutsAndCancellation:
    def test_slow_response_times_out(self, http_server: LocalServer) -> None:
        http_server.state.route("/slow", Route(delay=3.0))
        client = client_for(http_server, timeout=0.7)
        with pytest.raises(HttpError, match="timed out"):
            client.get(http_server.url("/slow"))

    def test_connection_refused_reports_an_error(self) -> None:
        scope = build_scope(
            [ScopeTarget(scheme="http", host="127.0.0.1", ports=[9], path_prefixes=["/"])]
        )
        client = HttpClient(PolicyGate(scope), profile=Profile.PASSIVE, timeout=1.0)
        with pytest.raises(HttpError):
            client.get("http://127.0.0.1:9/")

    def test_cancellation_stops_further_requests(self, http_server: LocalServer) -> None:
        from securion.net.http_client import Cancelled

        http_server.state.route("/c", Route())
        client = client_for(http_server)
        client.cancel()
        with pytest.raises(Cancelled):
            client.get(http_server.url("/c"))
        assert http_server.state.requests == []


class TestSensitiveDataHandling:
    def test_authorization_header_is_not_logged_in_the_url(self, http_server: LocalServer) -> None:
        http_server.state.route("/auth", Route())
        client = client_for(http_server)
        client.get(http_server.url("/auth"), headers={"Authorization": "Bearer supersecret123"})
        assert "supersecret123" not in client.audit_log[-1].url

    def test_response_headers_available_for_inspection(self, http_server: LocalServer) -> None:
        http_server.state.route(
            "/sec",
            Route(
                headers={
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'",
                }
            ),
        )
        response = client_for(http_server).get(http_server.url("/sec"))
        assert response.header("strict-transport-security") == "max-age=31536000"
        assert response.header("content-security-policy") == "default-src 'self'"

    def test_audit_log_records_method_and_status(self, http_server: LocalServer) -> None:
        http_server.state.route("/log", Route(status=204, body=""))
        client = client_for(http_server)
        client.get(http_server.url("/log"))
        entry = client.audit_log[-1]
        assert entry.method == "GET"
        assert entry.status == 204
        assert entry.url.endswith("/log")

    def test_audit_log_never_contains_header_values(self, http_server: LocalServer) -> None:
        http_server.state.route("/h3", Route())
        client = client_for(http_server)
        client.get(http_server.url("/h3"), headers={"Cookie": "session=abcdef123456"})
        dumped = " ".join(f"{e.method} {e.url} {e.status}" for e in client.audit_log)
        assert "abcdef123456" not in dumped


class TestDnsPinning:
    def test_resolver_returns_the_validated_address(self) -> None:
        """The client must connect to the address the gate approved, so a second
        DNS answer cannot move the connection elsewhere (rebinding)."""
        resolver = PinnedResolver()
        addresses = resolver.resolve("127.0.0.1")
        assert addresses
        assert any(a == "127.0.0.1" for a in addresses)

    def test_resolver_rejects_an_empty_host(self) -> None:
        with pytest.raises(HttpError):
            PinnedResolver().resolve("")

    def test_gate_exposes_the_approved_host_for_pinning(self, http_server: LocalServer) -> None:
        scope = build_scope(
            [ScopeTarget(scheme="http", host="127.0.0.1", ports=[http_server.port])]
        )
        gate = PolicyGate(scope)
        assert gate.check_url(http_server.url("/x")) is True
        assert gate.last_approved_host == "127.0.0.1"

    def test_unresolvable_host_is_an_http_error(self) -> None:
        scope = build_scope(
            [
                ScopeTarget(
                    scheme="http",
                    host="this-host-does-not-exist.invalid",
                    ports=[80],
                    path_prefixes=["/"],
                )
            ]
        )
        client = HttpClient(PolicyGate(scope), profile=Profile.PASSIVE, timeout=2.0)
        with pytest.raises(HttpError):
            client.get("http://this-host-does-not-exist.invalid/")


class TestTlsVerificationIsNotDisabled:
    def test_client_context_verifies_certificates(self) -> None:
        """AGENTS.md: TLS verification must never be weakened globally."""
        import ssl

        from securion.net.http_client import build_client_ssl_context

        context = build_client_ssl_context()
        assert context.verify_mode is ssl.CERT_REQUIRED
        assert context.check_hostname is True

    def test_client_has_no_verify_off_switch(self) -> None:
        from securion.net import http_client

        source = Path(http_client.__file__).read_text(encoding="utf-8")
        assert "CERT_NONE" not in source
        assert "_create_unverified_context" not in source
        assert "check_hostname = False" not in source
