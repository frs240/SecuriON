# Phase 3 implementation notes

Status: **complete for the passive surface**. This document records what Phase 3
delivers, what was verified against a real server, and what is deliberately not built.

## 1. What Phase 3 delivers

| Area | Delivered |
|---|---|
| HTTP client | `HttpClient`: scope-gated, per-hop redirect revalidation, budget, rate limit, timeout, cancellation, audit log |
| DNS pinning | `PinnedResolver`: resolve once, connect to the approved address (rebinding defence) |
| TLS | verifying client context; separate TLS probe; legacy-protocol and cipher assessment |
| Passive checks | HSTS, CSP, nosniff, clickjacking, Referrer-Policy, tech disclosure, cookies, CORS |
| CLI | `securion web scan --url ... --scope ... [--tls] [--source DIR] [--profile]` |
| Orchestration | `run_web_scan` with per-surface tool runs; failed TLS never erases HTTP findings |
| Reporting | audit log persisted in the scan and exported in `report.json` |

## 2. The security boundary is now real

Phase 1 built `PolicyGate` and tested it in isolation; nothing used it. Phase 3 makes
it load-bearing:

- `HttpClient` is constructed *with* a `PolicyGate` and cannot be built without one.
- Every request calls `check_url` before a socket opens.
- Every redirect hop calls `check_redirect`, and urllib's own redirect follower is
  disabled (`_NoRedirect`) so a redirect cannot slip past the gate.
- A refused URL never consumes budget, so a denial cannot exhaust the allowance.

Verified against a live local server, including the failure that matters: a redirect
to `169.254.169.254` (cloud metadata) is blocked, recorded in the scan's limitations,
and never fetched.

## 3. Verification performed in this environment

```text
python -m pytest                     -> 624 passed, 1 skipped
python -m ruff check .               -> All checks passed!
python -m ruff format --check .      -> 90 files already formatted
```

Real HTTP and TLS, not mocks:

| Target | Result |
|---|---|
| Hardened local server (HSTS, CSP, nosniff, frame-ancestors, Referrer-Policy) | 1 finding: the test server's own `Server:` header |
| Same server without those headers | 5 findings: CSP, clickjacking, nosniff, Referrer-Policy, disclosure |
| `https://www.python.org/` with `--tls` | TLSv1.3 / TLS_AES_128_GCM_SHA256, `verified=True`, **no weak-cipher finding** |
| `https://expired.badssl.com/` | verification failure recorded with OpenSSL's own message |

## 4. Bugs this phase found, and what they changed

Two false positives were caught by running the checks against real hosts rather than
hand-written response dicts. Both are now covered by regression tests.

1. **AES-128 flagged as weak.** `ssl.cipher()` reports the *symmetric key size*, which
   is 128 for both `TLS_AES_128_GCM_SHA256` (fine) and `RC4-SHA` (broken). The rule
   judged by bit count, so it flagged a well-configured host. It now judges the cipher
   *suite name*; bit count is a fallback only.
2. **Every verification failure attributed to hostname mismatch.** A self-signed
   certificate was reported as a name mismatch. The probe now records OpenSSL's actual
   `verify_message` and the finding names that cause.

A third bug was found by a unit test: `check_redirect` charged the request budget a
second time, so every redirect cost two units and halved the effective budget. Budget
is now charged in exactly one place (`check_url`).

## 5. Known limitations

1. **No active tests.** There is no injection, authentication, authorization or
   business-logic testing. `standard` currently only requires authorization
   acknowledgement; it does not add checks yet. This is the biggest gap between Phase 3
   as delivered and Phase 3 as described in `IMPLEMENTATION_PLAN.md`, and the next
   phase of work on the web surface.
2. **Passive checks read one URL.** They do not crawl, so a finding on a page you did
   not name is not found. There is no route inventory yet.
3. **TLS legacy-protocol detection is shallow.** It attempts a handshake below TLS 1.2
   and reports success or failure. It does not enumerate the full cipher list.
4. **The TLS probe reads the certificate with verification off in one narrow function.**
   That is unavoidable for reading a certificate the client rejects, and it is scoped to
   `_read_unverified` and never used to fetch application data — but it is the one place
   in the codebase where a non-verifying context exists, and should be reviewed
   carefully in any security audit of SecuriON itself.
5. **The audit log records URLs and statuses, not headers.** Body and header values are
   never persisted, so reproducing a finding from the log needs a re-run.
6. **The ZAP adapter is passive only.** `--adapters zap` runs a passive scan through
   a running daemon; the active scanner is never enabled by this adapter. ZAP was
   downloaded and run here (2.17.1 on Java 21) and the adapter was verified against it
   end-to-end — see section 4a. The active scanner needs the bounded authorized work
   that Phase 3's remaining scope covers.
7. **ZAP scope is enforced by URL + context, not by intercepting ZAP's traffic.** ZAP
   makes its own requests, so the seed URL is gate-checked first and a context is
   loaded into ZAP to keep it on-site. A redirect ZAP follows is not individually
   re-authorized the way SecuriON's own client does; the context is the boundary.

## 6. Decisions recorded

| Item | Decision | Reason |
|---|---|---|
| ZAP | Passive adapter, opt-in via `--adapters zap` | Verified end-to-end against a real daemon; active scanning deferred because it needs bounded authorization work, not because it is unverifiable |
| CORS wildcard | `informational` / `needs_review` | Wildcard is context-dependent; the blueprint says not to equate it with exploitability |
| Non-session cookies | Not judged | A theme cookie carries no authority; flagging it buries the session findings |
| TLS verification | Never disabled for client traffic | AGENTS.md; the probe uses a separate, function-scoped context |
| Audit log contents | Method, URL, status, timing | Header values may be credentials and must never be exported |

## 4a. ZAP adapter, verified against a real daemon

ZAP 2.17.1 was downloaded from the official release, run as a daemon on Java 21, and
the adapter was driven against it. The output below is real, not a shape written from
memory:

```text
securion web scan --url http://127.0.0.1:8091/ --scope scope.yaml \
    --adapters zap --zap-url http://127.0.0.1:8090 --format json

status: completed | findings: 4
  low      zap.10021  X-Content-Type-Options Header Missing
  low      zap.10036  Server Leaks Version Information via "Server" HTTP Response Header
  medium   zap.10020  Missing Anti-clickjacking Header
  medium   zap.10038  Content Security Policy (CSP) Header Not Set
tools: {'web-client': 'securion', 'zap': '2.17.1'}
```

Against a target the scope forbids, the adapter returns `NOT RUN` before ZAP is asked
to do anything:

```text
status: not_run
message: target refused by scope policy: port 8091 is not in the authorized port list
findings: 0
```

### Bugs the real daemon found

Four defects only a live ZAP exposed, each now regression-tested:

1. **`setContextInScope` needs `booleanInScope`.** Without it ZAP answers 400 and the
   scan would have run unscoped — the exact failure the call exists to prevent.
2. **Context creation is not idempotent.** A second scan hit `400 already_exists`; the
   adapter now checks `contextList` first.
3. **Passive scanning is asynchronous.** Reading alerts right after `accessUrl` returned
   zero findings for a target ZAP had already raised five against. The adapter now waits
   on `recordsToScan`, bounded by `scan_timeout`.
4. **ZAP sends `risk` as a word, with `riskcode` empty.** Mapping only the numeric field
   left every finding `severity: unknown`. Both spellings are now accepted.

And one in the orchestrator, not ZAP: `--zap-url` was applied to the adapter instance
used for *planning* while a fresh instance, on the default port, did the *running*.
The scan reported "not reachable" against a daemon that was up.

## 7. Next phase

Phase 5 (Android runtime via ADB) remains, and Phase 3's active-scanning work. ZAP's
active scanner is deliberately not enabled here: it sends payloads and needs the
bounded authorization and request-budget design that Phase 3's remaining scope covers.