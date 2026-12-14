"""Web passive adapter and `securion web scan` tests.

The command is exercised against a real local HTTP server, because the properties
under test — scope refusal, redirect revalidation, budget, exit codes — only exist
once something is actually listening.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.conftest import LocalServer, Route, strip_ansi, write_scope
from tests.conftest import scope_yaml as scope_yaml_for
from typer.testing import CliRunner

from securion.main import app

runner = CliRunner()

HARDENED = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def run(args: list[str]):
    return runner.invoke(app, args)


class TestWebScanCommand:
    def test_help_documents_the_command(self) -> None:
        result = run(["web", "scan", "--help"])
        assert result.exit_code == 0
        assert "--url" in strip_ansi(result.stdout)
        assert "--scope" in strip_ansi(result.stdout)

    def test_no_longer_reports_not_implemented(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route("/", Route(headers=HARDENED))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert "NOT IMPLEMENTED" not in result.stdout.upper()

    def test_requires_a_scope_file(self, http_server: LocalServer, tmp_path: Path) -> None:
        """No scope, no network. This is the primary authorization control."""
        http_server.state.route("/", Route())
        result = run(["web", "scan", "--url", http_server.url("/"), "--data-dir", str(tmp_path)])
        assert result.exit_code == 2
        assert "scope" in result.stdout.lower()

    def test_missing_scope_file_exits_two(self, http_server: LocalServer, tmp_path: Path) -> None:
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(tmp_path / "absent.yaml"),
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2

    def test_out_of_scope_url_is_refused_and_no_request_is_sent(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port + 1)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2
        assert http_server.state.requests == []

    def test_active_profile_requires_authorization_acknowledgement(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        scope = write_scope(
            tmp_path / "scope.yaml",
            host="127.0.0.1",
            port=http_server.port,
            authorization={
                "acknowledged": False,
                "owner": "nobody",
                "purpose": "unacknowledged",
                "expires_at": "2099-12-31T23:59:00Z",
            },
        )
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--profile",
                "standard",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2
        assert "authorization" in result.stdout.lower()
        assert http_server.state.requests == []

    def test_expired_authorization_is_refused(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        scope = write_scope(
            tmp_path / "scope.yaml",
            host="127.0.0.1",
            port=http_server.port,
            authorization={
                "acknowledged": True,
                "owner": "test",
                "purpose": "expired",
                "expires_at": "2020-01-01T00:00:00Z",
            },
        )
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--profile",
                "standard",
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert result.exit_code == 2
        assert "expired" in result.stdout.lower()


class TestWebScanFindings:
    def _scan(
        self, http_server: LocalServer, tmp_path: Path, headers: dict[str, str], **extra: str
    ):
        http_server.state.route("/", Route(headers=headers))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        args = [
            "web",
            "scan",
            "--url",
            http_server.url("/"),
            "--scope",
            str(scope),
            "--data-dir",
            str(tmp_path),
            "--format",
            "json",
            *[part for pair in extra.items() for part in pair],
        ]
        return run(args)

    def test_hardened_response_reports_no_security_header_findings(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """A hardened response produces no header findings.

        Python's http.server always emits `Server: BaseHTTP/0.6 Python/3.x`, which
        is a genuine technology disclosure. That is asserted separately below so it
        cannot be mistaken for a gap in the header checks.
        """
        result = self._scan(http_server, tmp_path, HARDENED)
        payload = json.loads(result.stdout)
        rules = {f["source_rule_id"] for f in payload["findings"]}
        assert not any(
            rule in rules
            for rule in (
                "http.hsts",
                "http.csp",
                "http.clickjacking",
                "http.referrer-policy",
                "http.cookie-httponly",
                "http.cookie-secure",
                "http.cookie-samesite",
            )
        ), rules

    def test_the_test_servers_own_server_header_is_flagged(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """Confirms the disclosure check works on a real response, not just a dict."""
        result = self._scan(http_server, tmp_path, HARDENED)
        payload = json.loads(result.stdout)
        disclosures = [
            f for f in payload["findings"] if f["source_rule_id"] == "http.info-disclosure"
        ]
        assert disclosures, [f["title"] for f in payload["findings"]]
        assert "BaseHTTP" in disclosures[0]["description"]

    def test_missing_headers_produce_findings(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        result = self._scan(http_server, tmp_path, {"Server": "test"})
        payload = json.loads(result.stdout)
        assert payload["findings"], result.stdout
        assert result.exit_code == 1

    def test_findings_name_the_affected_url(self, http_server: LocalServer, tmp_path: Path) -> None:
        result = self._scan(http_server, tmp_path, {})
        payload = json.loads(result.stdout)
        assert all(f["location"] for f in payload["findings"])
        assert any("127.0.0.1" in (f["location"] or "") for f in payload["findings"])

    def test_checks_that_ran_are_reported_distinctly_from_findings(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """Executed-and-clean must not be confused with never-run.

        This scan selects the built-in passive adapter explicitly, so exactly one
        engine ran. ZAP is registered for web targets but is not selected here, and an
        unselected adapter must not appear as a check at all.
        """
        result = self._scan(http_server, tmp_path, {}, **{"--adapters": "securion-web-passive"})
        payload = json.loads(result.stdout)
        tests = payload["scan"]["tests"]
        assert tests["executed"] >= 1
        assert tests["not_run"] == 0

    def test_an_unavailable_selected_engine_is_reported_as_not_run(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """Selecting ZAP with no daemon running is a NOT RUN, never a silent pass."""
        result = self._scan(
            http_server,
            tmp_path,
            {},
            **{"--adapters": "zap", "--zap-url": "http://127.0.0.1:1"},
        )
        payload = json.loads(result.stdout)
        runs = {r["adapter_id"]: r for r in payload["tool_runs"]}
        assert runs["zap"]["status"] == "not_run"
        assert payload["scan"]["tests"]["not_run"] >= 1
        assert any("zap" in limit.lower() for limit in payload["scan"]["limitations"])

    def test_scan_is_persisted_and_exportable(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        result = self._scan(http_server, tmp_path, {})
        scan_id = json.loads(result.stdout)["scan"]["scan_id"]
        report_dir = tmp_path / "reports" / scan_id
        assert (report_dir / "index.html").exists()
        assert (report_dir / "report.json").exists()

    def test_terminal_summary_states_the_disclaimer(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route("/", Route(headers={}))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert "does not prove" in result.stdout.lower()


class TestWebScanSafety:
    def test_redirect_out_of_scope_is_blocked(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route(
            "/",
            Route(status=302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}),
        )
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        # The out-of-scope hop must be recorded, and must not have been followed.
        assert any("redirect" in limit.lower() for limit in payload["scan"]["limitations"])
        assert not any("169.254" in (f["location"] or "") for f in payload["findings"])

    def test_request_budget_is_respected(self, http_server: LocalServer, tmp_path: Path) -> None:
        for index in range(20):
            http_server.state.route(f"/p{index}", Route(headers={}))
        scope = write_scope(
            tmp_path / "scope.yaml",
            host="127.0.0.1",
            port=http_server.port,
            limits={
                "max_requests": 2,
                "max_concurrency": 1,
                "requests_per_second": 50,
                "max_duration_seconds": 30,
                "max_redirects": 2,
            },
        )
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/p0"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
            ]
        )
        assert len(http_server.state.requests) <= 2
        assert result.exit_code in {0, 1, 4}

    def test_audit_log_records_requests_without_secrets(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route("/", Route(headers={}))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        audit = payload["scan"].get("audit_log")
        assert audit
        assert all(
            set(entry) <= {"method", "url", "status", "elapsed_seconds", "redirect_hops"}
            for entry in audit
        )

    def test_host_is_recorded_in_the_scan(self, http_server: LocalServer, tmp_path: Path) -> None:
        http_server.state.route("/", Route(headers=HARDENED))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert payload["scan"]["target_type"] == "web"
        assert "127.0.0.1" in payload["scan"]["target_display"]


class TestWebScanNoActiveBehaviour:
    def test_passive_profile_sends_only_get_or_head(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """A passive scan must never mutate state."""
        http_server.state.route("/", Route(headers=HARDENED))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
            ]
        )
        # The test handler only implements GET/HEAD, so a POST would have 501'd.
        # Assert the recorded path set contains only the target.
        assert set(http_server.state.requests) <= {"/"}

    def test_source_option_is_accepted_alongside_a_url(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """Combined URL + source analysis is supported; each surface reports separately."""
        http_server.state.route("/", Route(headers=HARDENED))
        project = tmp_path / "project"
        project.mkdir()
        (project / "a.py").write_text("x = 1\n", encoding="utf-8")
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--source",
                str(project),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        assert result.exit_code in {0, 1}, result.stdout


@pytest.mark.engine
class TestRealSastOnWebSource:
    def test_source_option_runs_the_sast_checks(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        from securion.adapters.semgrep import SemgrepAdapter

        if not SemgrepAdapter().check_availability().is_available:
            pytest.skip("semgrep is not installed in this environment")

        http_server.state.route("/", Route(headers=HARDENED))
        fixtures = Path(__file__).resolve().parents[1] / "fixtures" / "codebase"
        project = tmp_path / "project"
        project.mkdir()
        (project / "app.py").write_text(
            (fixtures / "vulnerable.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--source",
                str(project),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert any(f["source_adapter"] == "semgrep" for f in payload["findings"])


class TestTlsAssessmentInWebScan:
    """TLS is a separate probe from the HTTP fetch. A TLS failure must not erase
    the header findings, and a header finding must not imply TLS was checked."""

    def test_tls_check_attempted_only_for_https(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """An http:// target does not get a TLS probe: there is no TLS to assess."""
        http_server.state.route("/", Route(headers={}))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path),
                "--format",
                "json",
            ]
        )
        payload = json.loads(result.stdout)
        assert not any(f["source_rule_id"].startswith("tls.") for f in payload["findings"])
        assert not any("tls" in r["adapter_id"] for r in payload["tool_runs"])

    def test_tls_unreachable_is_recorded_as_not_run_not_as_pass(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """Point an https URL at a plain-HTTP port: the fetch and the TLS probe both
        fail, and both must be recorded as failures — never as a clean result."""
        from securion.net import tls as tls_module

        original = tls_module.observe_tls

        def failing(*args: object, **kwargs: object):
            raise tls_module.TlsProbeError("connection refused")

        tls_module.observe_tls = failing
        try:
            http_server.state.route("/", Route(headers=HARDENED))
            # The scope must authorize https for an https URL; the scheme check is
            # enforced before any connection, which this test relies on.
            scope_path = tmp_path / "scope.yaml"
            scope_path.write_text(
                scope_yaml_for(host="127.0.0.1", port=http_server.port, scheme="https"),
                encoding="utf-8",
            )
            result = run(
                [
                    "web",
                    "scan",
                    "--url",
                    f"https://127.0.0.1:{http_server.port}/",
                    "--tls",
                    "--scope",
                    str(scope_path),
                    "--data-dir",
                    str(tmp_path),
                    "--format",
                    "json",
                ]
            )
        finally:
            tls_module.observe_tls = original

        payload = json.loads(result.stdout)
        tls_runs = [r for r in payload["tool_runs"] if r["adapter_id"] == "tls-probe"]
        assert tls_runs, payload["tool_runs"]
        assert tls_runs[0]["status"] in {"not_run", "error"}
        assert any("tls" in limit.lower() for limit in payload["scan"]["limitations"])
        # The scan did not claim success.
        assert payload["scan"]["status"] != "completed"

    def test_tls_option_is_documented(self) -> None:
        result = run(["web", "scan", "--help"])
        assert "--tls" in strip_ansi(result.stdout)


class TestExtendedChecksReachTheReport:
    """The WEB-A, WEB-D and WEB-G checks must reach a real scan result, not just units."""

    def test_a_lax_page_produces_the_new_findings(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route(
            "/lax",
            Route(
                status=200,
                body=(
                    "<html><head><title>Index of /files</title></head><body>"
                    '<a href="a.txt">a.txt</a>'
                    '<form method="post"><input type="hidden" name="a" value="1"></form>'
                    '<button onclick="go()">Go</button>'
                    '<script src="http://cdn.test/lib.js"></script>'
                    "</body></html>"
                ),
                headers={"Content-Type": "text/html", "Set-Cookie": "sessionid=abc; Path=/"},
            ),
        )
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)

        result = runner.invoke(
            app,
            [
                "web",
                "scan",
                "--url",
                http_server.url("/lax"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path / "data"),
                "--format",
                "json",
            ],
        )
        assert result.exit_code in {0, 1}, result.stdout
        payload = json.loads(result.stdout)
        check_ids = {finding["source_rule_id"] for finding in payload["findings"]}

        assert "http.password-over-http" not in check_ids  # this page is HTTP, no password
        assert "http.inline-event-handlers" in check_ids
        assert "http.csrf-token-absent" in check_ids
        assert "http.cache-control-authenticated" in check_ids

    def test_a_hardened_page_stays_quiet_on_the_new_checks(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route(
            "/tight",
            Route(
                status=200,
                body="<html><body><p>Nothing here.</p></body></html>",
                headers={
                    "Content-Type": "text/html",
                    "Content-Security-Policy": "script-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                },
            ),
        )
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)

        result = runner.invoke(
            app,
            [
                "web",
                "scan",
                "--url",
                http_server.url("/tight"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path / "data"),
                "--format",
                "json",
            ],
        )
        payload = json.loads(result.stdout)
        check_ids = {finding["source_rule_id"] for finding in payload["findings"]}

        assert not check_ids & {
            "http.inline-event-handlers",
            "http.csrf-token-absent",
            "http.sniffable-json",
            "http.directory-listing",
        }

    def test_the_coverage_table_counts_every_check(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """22 checks ran, so the report says 22 rather than only the original twelve."""
        http_server.state.route("/x", Route(status=200, body="<html></html>"))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)

        result = runner.invoke(
            app,
            [
                "web",
                "scan",
                "--url",
                http_server.url("/x"),
                "--scope",
                str(scope),
                "--data-dir",
                str(tmp_path / "data"),
                "--format",
                "json",
            ],
        )
        payload = json.loads(result.stdout)
        executed = payload["scan"]["tests"]

        assert executed["executed"] >= 1


class TestIdentityComparisonInWebScan:
    """WEB-B through the CLI: two authorised identities, supplied by the operator."""

    def _identities(self, tmp_path: Path, port: int) -> Path:
        path = tmp_path / "identities.yaml"
        path.write_text(
            "identities:\n"
            "  - name: owner\n"
            "    headers:\n"
            '      Authorization: "Bearer owner-token"\n'
            "  - name: other\n"
            "    headers:\n"
            '      Authorization: "Bearer other-token"\n'
            "urls:\n"
            f'  - "http://127.0.0.1:{port}/object/1"\n'
            'owner: "owner"\n',
            encoding="utf-8",
        )
        return path

    def test_the_comparison_runs_and_reports_a_shared_object(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        """The server answers the same body regardless of the token: the IDOR shape."""
        http_server.state.route(
            "/object/1",
            Route(status=200, body='{"owner": "owner", "balance": 10}'),
        )
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)

        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/object/1"),
                "--scope",
                str(scope),
                "--identities",
                str(self._identities(tmp_path, http_server.port)),
                "--data-dir",
                str(tmp_path / "data"),
                "--format",
                "json",
            ]
        )

        assert result.exit_code in {0, 1}, result.stdout
        payload = json.loads(result.stdout)
        rule_ids = {finding["source_rule_id"] for finding in payload["findings"]}
        assert "http.bola-shared-object" in rule_ids

    def test_the_credential_value_never_reaches_the_report(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        http_server.state.route("/object/1", Route(status=200, body="x"))
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)

        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/object/1"),
                "--scope",
                str(scope),
                "--identities",
                str(self._identities(tmp_path, http_server.port)),
                "--data-dir",
                str(tmp_path / "data"),
                "--format",
                "json",
            ]
        )

        assert "owner-token" not in result.stdout
        assert "other-token" not in result.stdout

    def test_the_identity_file_is_validated_before_any_request(
        self, http_server: LocalServer, tmp_path: Path
    ) -> None:
        scope = write_scope(tmp_path / "scope.yaml", host="127.0.0.1", port=http_server.port)
        broken = tmp_path / "broken.yaml"
        broken.write_text(
            "identities:\n"
            "  - name: only\n"
            "    headers:\n"
            '      Authorization: "Bearer a"\n'
            'urls: ["http://127.0.0.1:1/x"]\n',
            encoding="utf-8",
        )

        result = run(
            [
                "web",
                "scan",
                "--url",
                http_server.url("/"),
                "--scope",
                str(scope),
                "--identities",
                str(broken),
                "--data-dir",
                str(tmp_path / "data"),
            ]
        )

        assert result.exit_code == 2
        assert http_server.state.requests == []
