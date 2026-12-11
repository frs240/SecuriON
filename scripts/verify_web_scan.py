"""Exercise `securion web scan` against real local servers, in CI.

Starts a hardened and a lax server, scans both, and asserts the difference. This is
the check that the passive rules discriminate rather than fire on everything.

Run: python scripts/verify_web_scan.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HARDENED_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}

#: Rule ids that a hardened response must not produce.
HEADER_RULES = {
    "http.hsts",
    "http.csp",
    "http.clickjacking",
    "http.x-content-type-options",
    "http.referrer-policy",
    "http.cookie-httponly",
    "http.cookie-secure",
    "http.cookie-samesite",
}

SCOPE_TEMPLATE = """authorization:
  acknowledged: true
  owner: "CI verification"
  purpose: "verify web scan"
  expires_at: "2099-12-31T23:59:00Z"
targets:
  - scheme: "http"
    host: "127.0.0.1"
    ports: [{port}]
    path_prefixes: ["/"]
limits:
  max_requests: 20
  max_concurrency: 1
  requests_per_second: 50
  max_duration_seconds: 30
  max_redirects: 2
"""


def serve(headers: dict[str, str]) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def scan(url: str, port: int, data_dir: Path, work: Path) -> tuple[int, dict]:
    scope = work / f"scope-{port}.yaml"
    scope.write_text(SCOPE_TEMPLATE.format(port=port), encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "securion.cli",
            "web",
            "scan",
            "--url",
            url,
            "--scope",
            str(scope),
            "--data-dir",
            str(data_dir),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if not completed.stdout.strip():
        print(f"no output from web scan (exit {completed.returncode})", file=sys.stderr)
        print(completed.stderr, file=sys.stderr)
        raise SystemExit(1)
    return completed.returncode, json.loads(completed.stdout)


def main() -> int:
    work = Path(tempfile.mkdtemp())
    data_dir = work / "data"

    hardened = serve(HARDENED_HEADERS)
    lax = serve({"Server": "nginx/1.18.0", "X-Powered-By": "Express"})
    try:
        hardened_exit, hardened_doc = scan(
            f"http://127.0.0.1:{hardened.server_address[1]}/",
            hardened.server_address[1],
            data_dir,
            work,
        )
        lax_exit, lax_doc = scan(
            f"http://127.0.0.1:{lax.server_address[1]}/",
            lax.server_address[1],
            data_dir,
            work,
        )
    finally:
        hardened.shutdown()
        lax.shutdown()

    hardened_rules = {f["source_rule_id"] for f in hardened_doc["findings"]}
    lax_rules = {f["source_rule_id"] for f in lax_doc["findings"]}

    problems: list[str] = []
    unexpected = hardened_rules & HEADER_RULES
    if unexpected:
        problems.append(f"hardened response produced header findings: {sorted(unexpected)}")
    if not lax_rules:
        problems.append("lax response produced no findings; the checks are not discriminating")
    if not lax_rules >= {"http.csp", "http.x-content-type-options", "http.clickjacking"}:
        problems.append(f"lax response missed expected findings; got {sorted(lax_rules)}")
    if hardened_exit not in (0, 1) or lax_exit not in (0, 1):
        problems.append(f"unexpected exit codes: hardened={hardened_exit} lax={lax_exit}")
    if not hardened_doc["scan"]["audit_log"]:
        problems.append("no requests were recorded in the audit log")

    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1

    print(
        f"OK: hardened -> {len(hardened_rules)} finding(s), "
        f"lax -> {len(lax_rules)} finding(s); audit log recorded "
        f"{len(hardened_doc['scan']['audit_log'])} request(s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
