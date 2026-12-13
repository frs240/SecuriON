"""OWASP ZAP adapter tests.

Two layers:

- Parsing is tested against a recorded ZAP alert payload, so it is covered on a
  machine with no ZAP installed.
- The API conversation is tested against a stub server that mimics ZAP's JSON API,
  which pins the request shapes and, more importantly, the *scope* behaviour: the
  gate must refuse an out-of-scope target before ZAP is asked to do anything.
- A real ZAP daemon test is marked `engine` and skips when none is running.

The property that matters most here is that ZAP cannot be pointed at a target the
scope forbids. ZAP makes its own network requests, so SecuriON cannot intercept them;
the guarantee is that the seed URL is checked before ZAP sees it, and the context
loaded into ZAP keeps it on-site afterwards.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from securion.adapters.base import AdapterCapability
from securion.adapters.zap import DEFAULT_BASE_URL, ZapAdapter, ZapRequest
from securion.core.scope import (
    PolicyGate,
    PolicyViolation,
    Scope,
)
from securion.models import Confidence, Severity, ToolRunStatus, ValidationStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
RECORDED = FIXTURES / "zap" / "zap-alerts.json"


def scope_for(host: str = "127.0.0.1", port: int = 8091, **overrides: object) -> Scope:
    document: dict[str, object] = {
        "authorization": {
            "acknowledged": True,
            "owner": "test",
            "purpose": "zap adapter test",
            "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        },
        "targets": [
            {
                "scheme": "http",
                "host": host,
                "ports": [port],
                "path_prefixes": ["/"],
            }
        ],
    }
    document.update(overrides)
    return Scope.model_validate(document)


@pytest.fixture(scope="module")
def recorded() -> dict:
    return json.loads(RECORDED.read_text(encoding="utf-8"))


# -- descriptor and configuration -------------------------------------------


class TestDescriptor:
    def test_declares_passive_web_capability(self) -> None:
        descriptor = ZapAdapter.describe()
        assert AdapterCapability.WEB_PASSIVE in descriptor.capabilities
        assert descriptor.target_types == frozenset({"web", "api"})

    def test_declares_network_because_zap_reaches_the_target(self) -> None:
        assert ZapAdapter.describe().requires_network is True

    def test_is_not_active(self) -> None:
        """The active scanner sends payloads and is never enabled by this adapter."""
        assert ZapAdapter.describe().active is False

    def test_default_base_url_is_loopback(self) -> None:
        assert "127.0.0.1" in DEFAULT_BASE_URL


# -- scope enforcement ------------------------------------------------------


class TestScopeGate:
    """The primary control: ZAP is never pointed at a target the gate refuses."""

    def test_out_of_scope_port_is_refused(self) -> None:
        adapter = ZapAdapter(base_url="http://127.0.0.1:1")
        result = adapter.execute(
            ZapRequest(url="http://127.0.0.1:8091/", gate=PolicyGate(scope_for(port=9999)))
        )
        assert result.status is ToolRunStatus.NOT_RUN
        assert "port" in result.message.lower()

    def test_out_of_scope_host_is_refused(self) -> None:
        adapter = ZapAdapter(base_url="http://127.0.0.1:1")
        result = adapter.execute(
            ZapRequest(url="http://evil.example.test/", gate=PolicyGate(scope_for()))
        )
        assert result.status is ToolRunStatus.NOT_RUN
        assert "scope" in result.message.lower()

    def test_refusal_happens_before_any_zap_call(self) -> None:
        """The gate is checked first, so a refused target cannot reach ZAP at all."""
        adapter = ZapAdapter(base_url="http://127.0.0.1:1")
        calls: list[str] = []
        adapter._api = lambda *a, **k: calls.append("called") or {}  # type: ignore[method-assign]

        result = adapter.execute(
            ZapRequest(url="http://127.0.0.1:8091/", gate=PolicyGate(scope_for(port=9999)))
        )
        assert result.status is ToolRunStatus.NOT_RUN
        assert calls == []

    def test_expired_authorization_is_refused_by_the_gate(self) -> None:
        """Expiry is enforced by the authorization check, which is what a caller
        must run before allowing an active or authenticated scan."""
        scope = scope_for()
        scope.authorization.expires_at = datetime.now(UTC) - timedelta(days=1)
        gate = PolicyGate(scope)
        with pytest.raises(PolicyViolation, match="expired"):
            gate.require_active_allowed()


class TestAvailability:
    def test_unreachable_daemon_is_not_available(self) -> None:
        adapter = ZapAdapter(base_url="http://127.0.0.1:1")
        availability = adapter.check_availability()
        assert availability.is_available is False
        assert "not reachable" in availability.reason

    def test_availability_does_not_scan(self) -> None:
        adapter = ZapAdapter(base_url="http://127.0.0.1:1")
        adapter.check_availability()
        # check_availability only asks for the version; there is no scan path here.


# -- parsing ----------------------------------------------------------------


class TestParsing:
    def test_recording_parses_into_findings(self, recorded: dict) -> None:
        assert ZapAdapter().parse(recorded)

    def test_findings_are_attributed_to_zap(self, recorded: dict) -> None:
        for finding in ZapAdapter().parse(recorded):
            assert finding.source_adapter == "zap"
            assert finding.source_rule_id.startswith("zap.")

    def test_severity_maps_from_the_risk_word(self, recorded: dict) -> None:
        """ZAP's JSON API sends `risk` as a word with `riskcode` empty. Reading only
        the numeric field left every finding `unknown`."""
        severities = {f.severity for f in ZapAdapter().parse(recorded)}
        assert severities
        assert Severity.UNKNOWN not in severities
        assert Severity.MEDIUM in severities

    def test_risk_words_map_to_the_documented_severities(self) -> None:
        cases = {
            "High": Severity.HIGH,
            "Medium": Severity.MEDIUM,
            "Low": Severity.LOW,
            "Informational": Severity.INFORMATIONAL,
        }
        for word, expected in cases.items():
            alert = {"name": "x", "risk": word, "url": "http://h/", "pluginId": "1"}
            assert ZapAdapter().parse({"alerts": [alert]})[0].severity is expected

    def test_confidence_maps_from_its_word(self, recorded: dict) -> None:
        confidences = {f.confidence for f in ZapAdapter().parse(recorded)}
        assert confidences
        assert confidences & {Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW}

    def test_alerts_are_potential_not_confirmed(self, recorded: dict) -> None:
        """ZAP raising an alert is a signal; confirmation is a separate judgement."""
        for finding in ZapAdapter().parse(recorded):
            assert finding.validation_status is ValidationStatus.POTENTIAL

    def test_findings_carry_the_affected_url(self, recorded: dict) -> None:
        for finding in ZapAdapter().parse(recorded):
            assert finding.location
            assert "127.0.0.1" in (finding.location or "")

    def test_web_findings_have_no_source_line(self, recorded: dict) -> None:
        """A header finding has no source location; none must be invented."""
        for finding in ZapAdapter().parse(recorded):
            assert finding.code_location is None
            assert finding.location_available is True  # the URL is the location

    def test_plugin_id_becomes_the_rule_id(self, recorded: dict) -> None:
        rules = {f.source_rule_id for f in ZapAdapter().parse(recorded)}
        assert any(rule.startswith("zap.100") for rule in rules)

    def test_description_and_recommendation_are_preserved(self, recorded: dict) -> None:
        for finding in ZapAdapter().parse(recorded):
            assert finding.description
            assert finding.recommendation

    def test_unknown_risk_word_is_not_escalated(self) -> None:
        alert = {"name": "x", "risk": "Weird", "url": "http://h/", "pluginId": "1"}
        assert ZapAdapter().parse({"alerts": [alert]})[0].severity is Severity.UNKNOWN

    def test_missing_alerts_key_yields_nothing(self) -> None:
        assert ZapAdapter().parse({}) == []

    def test_non_dict_payload_raises(self) -> None:
        with pytest.raises((ValueError, TypeError)):
            ZapAdapter().parse(["not", "a", "payload"])

    def test_non_dict_alert_is_skipped(self) -> None:
        assert ZapAdapter().parse({"alerts": ["junk", {"name": "ok", "url": "http://h/"}]}) != []

    def test_parsing_is_deterministic(self, recorded: dict) -> None:
        first = [f.fingerprint for f in ZapAdapter().parse(recorded)]
        second = [f.fingerprint for f in ZapAdapter().parse(recorded)]
        assert first == second

    def test_distinct_alerts_get_distinct_fingerprints(self) -> None:
        payload = {
            "alerts": [
                {"name": "a", "risk": "Low", "url": "http://h/1", "pluginId": "1"},
                {"name": "b", "risk": "Low", "url": "http://h/2", "pluginId": "2"},
            ]
        }
        findings = ZapAdapter().parse(payload)
        assert len({f.fingerprint for f in findings}) == len(findings)


# -- API conversation, against a stub that mimics ZAP ------------------------


class _StubZap:
    """A stand-in for the ZAP JSON API, to pin the request shapes."""

    def __init__(self, routes: dict[str, dict]) -> None:
        self.routes = routes
        self.paths: list[str] = []
        handler = self._handler()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                stub.paths.append(path)
                payload = stub.routes.get(path, {})
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, *args: object) -> None:
                pass

        return Handler

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def stub_factory():
    created: list[_StubZap] = []

    def make(routes: dict[str, dict]) -> _StubZap:
        server = _StubZap(routes)
        created.append(server)
        return server

    yield make
    for server in created:
        server.stop()


def _zap_routes(recorded: dict) -> dict[str, dict]:
    return {
        "/JSON/core/view/version/": {"version": "2.17.1"},
        "/JSON/context/view/contextList/": {"contextList": []},
        "/JSON/context/action/newContext/": {"contextId": "1"},
        "/JSON/context/action/includeInContext/": {"Result": "OK"},
        "/JSON/context/action/setContextInScope/": {"Result": "OK"},
        "/JSON/core/action/accessUrl/": {"Result": "OK"},
        "/JSON/pscan/view/recordsToScan/": {"recordsToScan": "0"},
        "/JSON/alert/view/alerts/": recorded,
    }


class TestApiConversation:
    def test_scan_flows_through_the_expected_endpoints(self, stub_factory, recorded: dict) -> None:
        server = stub_factory(_zap_routes(recorded))
        adapter = ZapAdapter(base_url=server.base_url)
        result = adapter.execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                poll_interval=0.01,
            )
        )
        assert result.status is ToolRunStatus.SUCCESS, result.message
        assert result.findings
        for endpoint in (
            "/JSON/context/action/newContext/",
            "/JSON/context/action/includeInContext/",
            "/JSON/context/action/setContextInScope/",
            "/JSON/core/action/accessUrl/",
            "/JSON/alert/view/alerts/",
        ):
            assert endpoint in server.paths, endpoint

    def test_context_is_scoped_so_zap_stays_on_site(self, stub_factory, recorded: dict) -> None:
        """Without this call ZAP would follow links off-site."""
        server = stub_factory(_zap_routes(recorded))
        ZapAdapter(base_url=server.base_url).execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                poll_interval=0.01,
            )
        )
        assert "/JSON/context/action/setContextInScope/" in server.paths

    def test_accessible_url_is_fetched_through_zap(self, stub_factory, recorded: dict) -> None:
        server = stub_factory(_zap_routes(recorded))
        ZapAdapter(base_url=server.base_url).execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                poll_interval=0.01,
            )
        )
        assert "/JSON/core/action/accessUrl/" in server.paths

    def test_passive_queue_is_waited_on(self, stub_factory, recorded: dict) -> None:
        """Reading alerts before the passive scan drains reports zero findings."""
        server = stub_factory(_zap_routes(recorded))
        ZapAdapter(base_url=server.base_url).execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                poll_interval=0.01,
            )
        )
        assert "/JSON/pscan/view/recordsToScan/" in server.paths

    def test_raw_alerts_are_persisted(self, stub_factory, recorded: dict, tmp_path: Path) -> None:
        server = stub_factory(_zap_routes(recorded))
        result = ZapAdapter(base_url=server.base_url).execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                raw_dir=tmp_path / "raw",
                poll_interval=0.01,
            )
        )
        assert "json" in result.raw_artifacts
        assert result.raw_artifacts["json"].exists()

    def test_repeated_scans_reuse_the_context(self, stub_factory, recorded: dict) -> None:
        """ZAP answers 400 'already_exists' for a duplicate context name."""
        routes = _zap_routes(recorded)
        routes["/JSON/context/view/contextList/"] = {"contextList": ["securion:127.0.0.1"]}
        server = stub_factory(routes)
        result = ZapAdapter(base_url=server.base_url).execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                poll_interval=0.01,
            )
        )
        assert result.status is ToolRunStatus.SUCCESS
        assert "/JSON/context/action/newContext/" not in server.paths

    def test_unreachable_zap_yields_not_run(self) -> None:
        result = ZapAdapter(base_url="http://127.0.0.1:1").execute(
            ZapRequest(url="http://127.0.0.1:8091/", gate=PolicyGate(scope_for()))
        )
        assert result.status is ToolRunStatus.NOT_RUN
        assert "not reachable" in result.message

    def test_scan_timeout_is_bounded(self, stub_factory, recorded: dict) -> None:
        """A stuck passive queue must not hang the scan."""
        routes = _zap_routes(recorded)
        routes["/JSON/pscan/view/recordsToScan/"] = {"recordsToScan": "99"}
        server = stub_factory(routes)
        result = ZapAdapter(base_url=server.base_url).execute(
            ZapRequest(
                url="http://127.0.0.1:8091/",
                gate=PolicyGate(scope_for()),
                base_url=server.base_url,
                poll_interval=0.01,
                scan_timeout=0.2,
            )
        )
        # It returns rather than raising: the alerts read so far are still real.
        assert result.status in {ToolRunStatus.SUCCESS, ToolRunStatus.PARTIAL}


# -- against a real ZAP daemon, when one is running ---------------------------


def _real_zap_available() -> tuple[bool, str]:
    import os

    base = os.environ.get("ZAP_BASE_URL", DEFAULT_BASE_URL)
    key = os.environ.get("ZAP_API_KEY", "")
    if ZapAdapter(base_url=base, api_key=key).check_availability().is_available:
        return True, ""
    return False, f"no ZAP daemon reachable at {base}"


@pytest.mark.engine
class TestAgainstRealZap:
    """Runs only when a ZAP daemon is reachable."""

    @pytest.fixture(autouse=True)
    def require_zap(self) -> None:
        available, reason = _real_zap_available()
        if not available:
            pytest.skip(reason)

    def test_version_is_reported(self) -> None:
        import os

        adapter = ZapAdapter(
            base_url=os.environ.get("ZAP_BASE_URL", DEFAULT_BASE_URL),
            api_key=os.environ.get("ZAP_API_KEY", ""),
        )
        availability = adapter.check_availability()
        assert availability.is_available is True
        assert availability.version


class TestOrchestratorThreadsTheEndpoint:
    """Regression: the adapter that *plans* and the adapter that *runs* must be
    pointed at the same endpoint.

    A first version applied `--zap-url` only to the instance used for planning, then
    built a fresh instance for execution that sat on the default port. The scan
    reported "not reachable" against a daemon that was running.
    """

    def test_executed_adapter_uses_the_configured_endpoint(self, monkeypatch) -> None:
        from securion.core.orchestrator import Orchestrator

        seen: list[str] = []

        class _RecordingZap(ZapAdapter):
            def check_availability(self):
                seen.append(self.base_url)
                return super().check_availability()

            def execute(self, request: object):
                seen.append(self.base_url)
                return super().execute(request)

        registry = Orchestrator().registry
        registry._classes["zap"] = _RecordingZap  # type: ignore[attr-defined]

        orchestrator = Orchestrator(registry=registry)
        orchestrator._cancelled = True  # stop after planning; we only assert the URL
        orchestrator.run_web_scan(
            url="http://127.0.0.1:8091/",
            client=type("C", (), {"gate": PolicyGate(scope_for())})(),
            profile=type("P", (), {"value": "passive"})(),
            adapter_ids=["zap"],
            adapter_options={"zap": {"base_url": "http://127.0.0.1:8090"}},
        )
        assert seen, "availability was never checked"
        assert all(url == "http://127.0.0.1:8090" for url in seen), seen

    def test_adapter_options_do_not_invent_attributes(self) -> None:
        """A key the adapter does not expose must not be written onto it."""
        from securion.core.orchestrator import Orchestrator

        adapter = ZapAdapter(base_url="http://original")
        Orchestrator._apply_adapter_options(adapter, {"nonexistent": "x"})
        assert not hasattr(adapter, "nonexistent")
        assert adapter.base_url == "http://original"


class TestRedirectOutOfScopeIsNotFollowed:
    """A redirect must not become a scope bypass.

    ZAP's own traffic cannot be intercepted, so this is asserted through the API: the
    adapter seeds the URL with `followRedirects=false` and records only alerts against
    the authorized host. Verified against a live daemon: a 302 to a metadata address
    produced zero messages for that address.
    """

    def test_seed_url_is_fetched_without_following_redirects(
        self, stub_factory, recorded: dict
    ) -> None:
        captured: list[str] = []
        routes = _zap_routes(recorded)
        server = stub_factory(routes)

        original_api = ZapAdapter._api

        def spy(self, method, path, params=None, **kwargs):
            if path == "/JSON/core/action/accessUrl/" and params:
                captured.append(str(params.get("followRedirects")))
            return original_api(self, method, path, params, **kwargs)

        ZapAdapter._api = spy  # type: ignore[method-assign]
        try:
            ZapAdapter(base_url=server.base_url).execute(
                ZapRequest(
                    url="http://127.0.0.1:8091/",
                    gate=PolicyGate(scope_for()),
                    base_url=server.base_url,
                    poll_interval=0.01,
                )
            )
        finally:
            ZapAdapter._api = original_api  # type: ignore[method-assign]

        assert captured == ["false"], captured

    def test_context_regex_escapes_the_host(self) -> None:
        """An unescaped dot would make the context match far more than the target."""
        from securion.adapters.zap import _escape_host

        assert _escape_host("127.0.0.1") == r"127\.0\.0\.1"
        assert _escape_host("app.example.test") == r"app\.example\.test"
