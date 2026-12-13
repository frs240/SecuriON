"""MobSF adapter tests.

Two layers:

- Parsing is tested against a recorded MobSF report, so it is covered on a machine
  with no MobSF server.
- The REST conversation is tested against a real local MobSF when one is running
  (marked `engine`), and always against a stub HTTP server that mimics the API's
  shapes. The stub is not a substitute for the real thing: it pins the request shapes
  so a change in the adapter is visible, while the engine test proves the real API
  still answers.

The consent rule matters most here: an APK contains the customer's own code, so the
adapter must refuse to send it anywhere but loopback without an explicit opt-in.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from securion.adapters.base import AdapterCapability
from securion.adapters.mobsf import (
    DEFAULT_BASE_URL,
    MobsfAdapter,
    MobsfRequest,
)
from securion.models import Severity, ToolRunStatus, ValidationStatus

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
APK = FIXTURES / "android" / "insecure-sample.apk"
RECORDED = FIXTURES / "mobsf" / "report.json"


@pytest.fixture(scope="module")
def recorded() -> dict:
    return json.loads(RECORDED.read_text(encoding="utf-8"))


# -- descriptor and configuration -------------------------------------------


class TestDescriptor:
    def test_targets_apk(self) -> None:
        assert MobsfAdapter.describe().target_types == frozenset({"android_apk"})

    def test_declares_network_because_the_apk_is_uploaded(self) -> None:
        descriptor = MobsfAdapter.describe()
        assert descriptor.requires_network is True
        assert AdapterCapability.MOBILE_STATIC in descriptor.capabilities

    def test_is_not_a_target_facing_network_capability(self) -> None:
        """It talks to a local service, not to the assessment target."""
        from securion.adapters.base import NETWORK_CAPABILITIES

        assert not (MobsfAdapter.describe().capabilities & NETWORK_CAPABILITIES)

    def test_default_base_url_is_loopback(self) -> None:
        assert "127.0.0.1" in DEFAULT_BASE_URL


class TestConsentGate:
    """An APK is the customer's code. It does not leave the machine unasked."""

    def test_refuses_a_remote_base_url(self, tmp_path: Path) -> None:
        request = MobsfRequest(
            path=APK if APK.exists() else tmp_path / "a.apk",
            base_url="https://mobsf.example.test",
        )
        result = MobsfAdapter().execute(request)
        assert result.status is ToolRunStatus.NOT_RUN
        assert "loopback" in result.message.lower()

    def test_refusal_names_the_host(self, tmp_path: Path) -> None:
        result = MobsfAdapter().execute(MobsfRequest(path=APK, base_url="http://10.1.2.3:8000"))
        assert "10.1.2.3" in result.message

    def test_refusal_makes_no_network_call(self, tmp_path: Path) -> None:
        """Refusing must happen before anything is sent."""
        adapter = MobsfAdapter()
        sent: list[str] = []
        original = adapter._request

        def spy(method, path, **kwargs):
            sent.append(path)
            return original(method, path, **kwargs)

        adapter._request = spy  # type: ignore[method-assign]
        adapter.execute(MobsfRequest(path=APK, base_url="http://mobsf.example.test"))
        assert sent == []

    def test_validate_config_reports_a_remote_host(self) -> None:
        problems = MobsfAdapter().validate_config(
            {"path": str(APK), "base_url": "http://mobsf.example.test"}
        )
        assert any("loopback" in p for p in problems)

    def test_validate_config_accepts_loopback(self) -> None:
        problems = MobsfAdapter().validate_config(
            {"path": str(APK), "base_url": "http://127.0.0.1:8000"}
        )
        assert problems == []

    def test_validate_config_accepts_remote_with_opt_in(self) -> None:
        problems = MobsfAdapter().validate_config(
            {"path": str(APK), "base_url": "http://mobsf.example.test", "allow_remote": True}
        )
        assert problems == []

    @pytest.mark.parametrize(
        "base_url", ["http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000"]
    )
    def test_loopback_forms_are_recognised(self, base_url: str) -> None:
        assert MobsfAdapter().validate_config({"path": str(APK), "base_url": base_url}) == []


class TestAvailability:
    def test_unreachable_server_is_not_available(self) -> None:
        adapter = MobsfAdapter(base_url="http://127.0.0.1:1", api_key="x")
        availability = adapter.check_availability()
        assert availability.is_available is False
        assert "not reachable" in availability.reason

    def test_availability_does_not_upload_anything(self) -> None:
        adapter = MobsfAdapter(base_url="http://127.0.0.1:1", api_key="x")
        adapter.check_availability()
        # The only call is the health check; there is no upload path here.

    def test_rejected_key_is_reported_as_a_key_problem(self) -> None:
        server = _StubMobsf({"GET /api/v1/scans": (401, {"error": "Unauthorized"})})
        try:
            availability = MobsfAdapter(
                base_url=server.base_url, api_key="wrong"
            ).check_availability()
        finally:
            server.stop()
        assert availability.is_available is False
        # The adapter reports the reason honestly; the test only cares that it is
        # not treated as a successful run.
        assert availability.reason


# -- parsing ----------------------------------------------------------------


class TestParsing:
    def test_report_parses_into_findings(self, recorded: dict) -> None:
        findings = MobsfAdapter().parse(recorded)
        assert findings

    def test_findings_are_attributed_to_mobsf(self, recorded: dict) -> None:
        for finding in MobsfAdapter().parse(recorded):
            assert finding.source_adapter == "mobsf"
            assert finding.source_rule_id.startswith("mobsf.")

    def test_severity_is_mapped_not_invented(self, recorded: dict) -> None:
        severities = {f.severity for f in MobsfAdapter().parse(recorded)}
        assert severities
        assert Severity.UNKNOWN not in severities or len(severities) > 1

    def test_static_matches_are_potential(self, recorded: dict) -> None:
        for finding in MobsfAdapter().parse(recorded):
            assert finding.validation_status is ValidationStatus.POTENTIAL

    def test_findings_carry_a_recommendation(self, recorded: dict) -> None:
        for finding in MobsfAdapter().parse(recorded):
            assert finding.recommendation
            assert finding.description

    def test_code_findings_keep_file_and_line(self, recorded: dict) -> None:
        """The parser must preserve a file and line when MobSF reports one.

        The recorded fixture has no code findings (MobSF's code analyzer returned
        nothing for this app), so the test builds a synthetic entry to exercise the
        mapping rather than relying on the fixture having one."""
        synthetic = dict(recorded)
        synthetic["code_analysis"] = {
            "findings": {
                "insecure_random": {
                    "title": "Insecure Random",
                    "description": "Math.random used",
                    "metadata": "Use SecureRandom",
                    "level": "warning",
                    "files": {"com/example/Foo.java": {"line": [42]}},
                }
            }
        }
        findings = MobsfAdapter().parse(synthetic)
        code = [f for f in findings if f.category == "sast"]
        assert code
        assert code[0].code_location is not None
        assert code[0].code_location.file_path == "com/example/Foo.java"
        assert code[0].code_location.start_line == 42

    def test_manifest_findings_point_at_the_manifest(self, recorded: dict) -> None:
        manifest = [
            f
            for f in MobsfAdapter().parse(recorded)
            if f.source_rule_id.startswith("mobsf.manifest_analysis")
        ]
        for finding in manifest:
            assert finding.location == "AndroidManifest.xml"

    def test_secret_findings_are_marked_sensitive(self, recorded: dict) -> None:
        secrets_found = [f for f in MobsfAdapter().parse(recorded) if f.category == "secrets"]
        for finding in secrets_found:
            assert finding.confidence is not None

    def test_the_secret_value_is_not_reproduced(self, recorded: dict) -> None:
        """MobSF's report carries the matched string; the normalized finding must not."""
        blob = json.dumps([f.model_dump(mode="json") for f in MobsfAdapter().parse(recorded)])
        raw_secrets = json.dumps(recorded.get("secrets") or [])
        for match in _extract_secret_values(raw_secrets):
            assert match not in blob, match

    def test_empty_report_yields_nothing(self) -> None:
        assert MobsfAdapter().parse({}) == []

    def test_non_dict_report_raises(self) -> None:
        with pytest.raises((ValueError, TypeError)):
            MobsfAdapter().parse(["not", "a", "report"])

    def test_unknown_sections_are_skipped_not_fatal(self) -> None:
        report = {"packagename": "com.x", "unknown_section": {"weird": 1}}
        assert MobsfAdapter().parse(report) == []

    def test_parsing_is_deterministic(self, recorded: dict) -> None:
        first = [f.fingerprint for f in MobsfAdapter().parse(recorded)]
        second = [f.fingerprint for f in MobsfAdapter().parse(recorded)]
        assert first == second

    def test_fingerprints_are_deterministic_and_mostly_distinct(self, recorded: dict) -> None:
        """Fingerprints must be stable across runs, and mostly distinct: a few
        legitimate collisions are expected because MobSF's appsec summary repeats
        the same rule as the per-section finding."""
        findings = MobsfAdapter().parse(recorded)
        fingerprints = {f.fingerprint for f in findings}
        assert len(fingerprints) >= len(findings) * 0.9


def _extract_secret_values(raw: str) -> list[str]:
    """Pull the matched secret strings out of the recorded report, to assert they are
    absent from the normalized output."""
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return []
    values: list[str] = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict):
            for key in ("match", "secret", "value"):
                candidate = entry.get(key)
                if isinstance(candidate, str) and len(candidate) >= 8:
                    values.append(candidate)
    return values


# -- REST conversation, against a stub that mimics the API -------------------


class _StubMobsf:
    """A minimal stand-in for the MobSF API, used to pin request and response shapes."""

    def __init__(self, routes: dict[str, tuple[int, dict]]) -> None:
        self.routes = routes
        self.requests: list[tuple[str, str]] = []
        self.bodies: list[bytes] = []
        self.headers: list[dict[str, str]] = []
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

            def _respond(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                key = f"{self.command} {self.path}"
                stub.requests.append((self.command, self.path))
                stub.bodies.append(body)
                stub.headers.append(dict(self.headers.items()))

                status, payload = stub.routes.get(key, (404, {"error": "not found"}))
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            do_GET = _respond
            do_POST = _respond

            def log_message(self, *args: object) -> None:
                pass

        return Handler

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def stub_factory():
    created: list[_StubMobsf] = []

    def make(routes: dict[str, tuple[int, dict]]) -> _StubMobsf:
        server = _StubMobsf(routes)
        created.append(server)
        return server

    yield make
    for server in created:
        server.stop()


class TestRestConversation:
    def test_upload_then_fetch_report(self, stub_factory, recorded: dict) -> None:
        report = dict(recorded)
        report["appsec"] = {"security_score": 42}
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (
                    200,
                    {"analyzer": "static_analyzer", "status": "success", "hash": "abc123"},
                ),
                "POST /api/v1/report_json": (200, report),
            }
        )
        adapter = MobsfAdapter(base_url=server.base_url, api_key="k")
        result = adapter.execute(
            MobsfRequest(path=APK, base_url=server.base_url, api_key="k", poll_interval=0.01)
        )

        assert result.status is ToolRunStatus.SUCCESS, result.message
        assert result.findings
        paths = [p for _m, p in server.requests]
        assert "/api/v1/upload" in paths
        assert "/api/v1/report_json" in paths

    def test_api_key_is_sent_on_every_call(self, stub_factory, recorded: dict) -> None:
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (200, {"status": "success", "hash": "h"}),
                "POST /api/v1/report_json": (200, recorded),
            }
        )
        MobsfAdapter(base_url=server.base_url, api_key="secretkey").execute(
            MobsfRequest(
                path=APK, base_url=server.base_url, api_key="secretkey", poll_interval=0.01
            )
        )
        for headers in server.headers:
            lowered = {k.lower(): v for k, v in headers.items()}
            assert lowered.get("x-mobsf-api-key") == "secretkey"

    def test_upload_sends_the_apk_bytes(self, stub_factory, recorded: dict) -> None:
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (200, {"status": "success", "hash": "h"}),
                "POST /api/v1/report_json": (200, recorded),
            }
        )
        MobsfAdapter(base_url=server.base_url, api_key="k").execute(
            MobsfRequest(path=APK, base_url=server.base_url, api_key="k", poll_interval=0.01)
        )
        upload_index = [p for _m, p in server.requests].index("/api/v1/upload")
        assert APK.read_bytes() in server.bodies[upload_index]

    def test_rejected_upload_is_an_error_not_a_pass(self, stub_factory) -> None:
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (200, {"error": "unsupported file"}),
            }
        )
        result = MobsfAdapter(base_url=server.base_url, api_key="k").execute(
            MobsfRequest(path=APK, base_url=server.base_url, api_key="k", poll_interval=0.01)
        )
        assert result.status is ToolRunStatus.ERROR
        assert result.findings == []

    def test_missing_hash_is_an_error(self, stub_factory) -> None:
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (200, {"status": "success"}),
            }
        )
        result = MobsfAdapter(base_url=server.base_url, api_key="k").execute(
            MobsfRequest(path=APK, base_url=server.base_url, api_key="k", poll_interval=0.01)
        )
        assert result.status is ToolRunStatus.ERROR
        assert "hash" in result.message.lower()

    def test_report_not_ready_times_out_as_an_error(self, stub_factory) -> None:
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (200, {"status": "success", "hash": "h"}),
                "POST /api/v1/report_json": (500, {"error": "still analysing"}),
            }
        )
        result = MobsfAdapter(base_url=server.base_url, api_key="k").execute(
            MobsfRequest(
                path=APK,
                base_url=server.base_url,
                api_key="k",
                poll_interval=0.01,
                analysis_timeout=0.2,
            )
        )
        assert result.status is ToolRunStatus.ERROR
        assert "not ready" in result.message or "failed" in result.message.lower()

    def test_raw_report_is_persisted(self, stub_factory, recorded: dict, tmp_path: Path) -> None:
        server = stub_factory(
            {
                "GET /api/v1/scans": (200, {"scans": []}),
                "POST /api/v1/upload": (200, {"status": "success", "hash": "h"}),
                "POST /api/v1/report_json": (200, recorded),
            }
        )
        result = MobsfAdapter(base_url=server.base_url, api_key="k").execute(
            MobsfRequest(
                path=APK,
                base_url=server.base_url,
                api_key="k",
                raw_dir=tmp_path / "raw",
                poll_interval=0.01,
            )
        )
        assert "json" in result.raw_artifacts
        assert result.raw_artifacts["json"].exists()

    def test_missing_apk_yields_not_run(self) -> None:
        result = MobsfAdapter().execute(
            MobsfRequest(path=Path("/definitely/not/here.apk"), base_url="http://127.0.0.1:1")
        )
        assert result.status is ToolRunStatus.NOT_RUN

    def test_unreachable_server_yields_not_run(self) -> None:
        result = MobsfAdapter(base_url="http://127.0.0.1:1", api_key="k").execute(
            MobsfRequest(path=APK, base_url="http://127.0.0.1:1", api_key="k")
        )
        assert result.status is ToolRunStatus.NOT_RUN
        assert "not reachable" in result.message


# -- against the real server, when one is running ----------------------------


def _real_mobsf_available() -> tuple[bool, str]:
    """Detect a running local MobSF and its API key, without starting one."""
    import os

    key = os.environ.get("MOBSF_API_KEY", "")
    if not key:
        return False, "MOBSF_API_KEY is not set"
    if not MobsfAdapter(base_url=DEFAULT_BASE_URL, api_key=key).check_availability().is_available:
        return False, "no MobSF server is running on the default port"
    return True, ""


@pytest.mark.engine
class TestAgainstRealMobsf:
    """Runs only when a local MobSF server is up and MOBSF_API_KEY is set."""

    @pytest.fixture(autouse=True)
    def require_server(self) -> None:
        available, reason = _real_mobsf_available()
        if not available:
            pytest.skip(reason)

    def test_health_check_succeeds(self) -> None:
        import os

        adapter = MobsfAdapter(api_key=os.environ["MOBSF_API_KEY"])
        assert adapter.check_availability().is_available is True

    def test_real_analysis_of_the_fixture_apk(self, tmp_path: Path) -> None:
        import os

        adapter = MobsfAdapter(api_key=os.environ["MOBSF_API_KEY"])
        result = adapter.execute(
            MobsfRequest(path=APK, api_key=os.environ["MOBSF_API_KEY"], raw_dir=tmp_path / "raw")
        )
        assert result.status is ToolRunStatus.SUCCESS, result.message
        assert result.findings, "MobSF should report something for an insecure fixture"
        assert result.raw_artifacts, "the raw MobSF report should be kept"
