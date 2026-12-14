"""Shared test fixtures, including a real local HTTP server.

HTTP behaviour (redirects, timeouts, redirect chains) is tested against an actual
socket rather than a mock, because the properties under test — scope revalidation
per hop, DNS pinning, budgets, rate limits — only exist once something is really
listening.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest


@dataclass
class Route:
    """One canned response."""

    status: int = 200
    body: str = "<html><body>ok</body></html>"
    headers: dict[str, str] = field(default_factory=dict)
    delay: float = 0.0


@dataclass
class ServerState:
    """Routes and a request log the tests can assert against."""

    routes: dict[str, Route] = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)
    headers_seen: list[dict[str, str]] = field(default_factory=list)

    def route(self, path: str, route: Route) -> None:
        self.routes[path] = route

    def hits(self, path: str) -> int:
        return sum(1 for request in self.requests if request == path)


def _make_handler(state: ServerState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            self._respond()

        def do_HEAD(self) -> None:
            self._respond(body=False)

        def _respond(self, body: bool = True) -> None:
            import time

            path = self.path.split("?", 1)[0]
            state.requests.append(path)
            state.headers_seen.append(dict(self.headers.items()))

            route = state.routes.get(path, Route(status=404, body="not found"))
            if route.delay:
                time.sleep(route.delay)

            payload = route.body.encode("utf-8")
            self.send_response(route.status)
            for name, value in route.headers.items():
                self.send_header(name, value)
            if not any(k.lower() == "content-length" for k in route.headers):
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if body:
                self.wfile.write(payload)

        def log_message(self, *args: Any) -> None:
            pass  # keep test output pristine

    return Handler


@dataclass
class LocalServer:
    host: str
    port: int
    state: ServerState
    _server: ThreadingHTTPServer

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def shutdown(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def http_server() -> Iterator[LocalServer]:
    """A real HTTP server on loopback, which the blueprint requires stay testable."""
    state = ServerState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    host, port = server.server_address[0], server.server_address[1]
    test_server = LocalServer(host=host, port=port, state=state, _server=server)
    try:
        yield test_server
    finally:
        test_server.shutdown()
        thread.join(timeout=5)


@pytest.fixture
def fixture_root() -> Path:
    return Path(__file__).resolve().parent / "fixtures"


def scope_yaml(*, host: str, port: int, scheme: str = "http", **overrides: Any) -> str:
    """Build a scope document valid for the local test server."""
    import yaml

    document: dict[str, Any] = {
        "authorization": {
            "acknowledged": True,
            "owner": "Test suite",
            "purpose": "Local integration testing",
            "expires_at": "2099-12-31T23:59:00Z",
        },
        "targets": [
            {
                "scheme": scheme,
                "host": host,
                "ports": [port],
                "path_prefixes": ["/"],
                "include_subdomains": False,
            }
        ],
        "limits": {
            "max_requests": 100,
            "max_concurrency": 2,
            "requests_per_second": 50,
            "max_duration_seconds": 60,
            "max_redirects": 3,
        },
    }
    document.update(overrides)
    for key, value in overrides.items():
        if key in ("limits", "exclusions"):
            document[key] = value
    return yaml.safe_dump(document)


def write_scope(
    path: Path, *, host: str, port: int, scheme: str = "http", **overrides: Any
) -> Path:
    path.write_text(scope_yaml(host=host, port=port, scheme=scheme, **overrides), encoding="utf-8")
    return path


__all__ = [
    "LocalServer",
    "Route",
    "ServerState",
    "fixture_root",
    "http_server",
    "json",
    "scope_yaml",
    "write_scope",
]


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from captured output.

    GitHub Actions sets `FORCE_COLOR`, so Typer styles its help output there and not on
    a Windows runner. Rich wraps the styling *inside* an option name —
    `\\x1b[1;36m-\\x1b[0m\\x1b[1;36m-apk\\x1b[0m` — so `"--apk" in stdout` fails even though
    the text a user reads is correct. Assertions on help text must strip the styling
    first; this is why every `--help` assertion failed on Linux CI and nowhere else.
    """
    import re

    return re.sub(r"\x1b\[[0-9;]*m", "", text)
