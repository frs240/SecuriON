# Changelog

All notable changes to SecuriON are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added — Phase 3: passive web assessment

- Scope-limited HTTP client: every request authorized before a socket opens, every
  redirect hop re-authorized, urllib's own redirect follower disabled so a redirect
  cannot bypass the gate, request budget, rate limit, duration cap, timeouts,
  cancellation, and an audit log that records method/URL/status but never header values.
- DNS pinning: the client resolves once and connects to the address the gate approved.
- TLS: verifying client context (never weakened) plus a separate probe that reports
  version, cipher, certificate expiry, hostname match, chain verification and
  legacy-protocol support.
- Passive checks: HSTS, CSP (including `unsafe-inline` and wildcard sources),
  `X-Content-Type-Options`, clickjacking, `Referrer-Policy`, technology disclosure,
  session-cookie attributes and CORS policy.
- `securion web scan --url ... --scope ... [--tls] [--source DIR]`, requiring a scope
  file. `standard` additionally requires `--confirm-authorized`; neither bypasses scope.
- Checks that ran are recorded separately from checks that found nothing, so a report
  never implies an untested area is clean.
- Audit log persisted with the scan and exported in `report.json`.
- 624 tests as of Phase 3.

### Fixed

- A redirect hop charged the request budget twice, halving every effective budget.
- AES-128-GCM was reported as a weak cipher. Cipher strength is now judged from the
  suite name; bit count alone cannot distinguish AES-128 from RC4.
- Every certificate verification failure was attributed to a hostname mismatch. The
  probe now records OpenSSL's own reason and the finding names the real cause.

### Notes

- OWASP ZAP is **not** integrated: it is not installed in this environment, and the
  project does not claim an integration it cannot execute. See
  `docs/PHASE3_NOTES.md` section 5.
- No active tests are implemented. `standard` adds an authorization requirement but not
  yet any active checks.

### Added — Phase 2: source-code assessment

- Adapter contract and registry: every external engine sits behind a typed
  interface that declares capabilities, target types, network behaviour and
  execution limits. The orchestrator never imports an engine module.
- `securion code scan` with `--path`, `--profile`, `--checks`, `--adapters`,
  `--allow-advisory-network` and `--format`.
- SAST adapter over Semgrep, plus SecuriON's own rule pack
  (`rules/python/security.yaml`) covering SQL injection, command injection,
  deserialization, path traversal, weak cryptography, weak random, disabled TLS
  verification, debug mode and raw HTML responses.
- Built-in secret scanner: recognised token formats, private-key blocks and
  literal credential assignments, with placeholder and environment-indirection
  suppression. The matched value is never recorded in a finding, evidence,
  artifact or log; evidence is marked sensitive and excluded from exports.
- SCA adapter over pip-audit behind explicit, informed consent. Off by default;
  sends dependency names and versions only; never modifies dependencies.
- Safe subprocess runner: argument lists, `shell=False`, timeouts, closed stdin,
  a credential-free environment, and executable resolution that also finds tools
  installed into SecuriON's own virtualenv.
- Safe directory traversal: size and file limits, binary-content sniffing,
  symlinks not followed, ignored-directory pruning, and a reported list of
  skipped files.
- Orchestrator: capability-aware planning, one `ToolRun` per adapter, partial
  results preserved, adapter crashes contained as `ERROR`, cancellation, and a
  derived scan status (all-`NOT_RUN` becomes `failed`, never a clean pass).
- Raw engine output stored under `reports/<scan-id>/raw/<adapter>/` for traceability.
- 484 tests, including real-engine tests marked `engine`.

### Notes

- Android (MobSF) and API adapters remain unimplemented; those commands exit `3` with
  `NOT IMPLEMENTED` and simulate nothing.
- Dependency findings carry `severity: unknown` because pip-audit publishes no
  severity. See `docs/PHASE2_NOTES.md` section 5 and `docs/PHASE3_NOTES.md` section 5
  for all limitations.

## [0.1.0] - 2026-12-11

### Added — foundation

- Python package using the `src/` layout, installable with `pip install -e .`.
- Typer CLI with `--help`, `--version`, and an exit-code contract documented in help.
- `securion doctor`: reports Python, platform, package version, configuration
  validity, database health, and the availability of each planned external engine.
  Missing optional tools are reported as `NOT AVAILABLE` and never crash the CLI.
- Configuration loading with schema validation; unknown keys, invalid types, and
  plaintext secrets in the config file are rejected with actionable messages.
- Authorization/scope model and policy gate: host, scheme, port, path-prefix,
  subdomain, exclusion, expiry, and request-budget rules, plus redirect
  revalidation and profile gating. No network adapter is implemented yet.
- Common data model: `Scan`, `Finding`, `Evidence`, `ToolRun`, `CodeLocation`,
  and the documented status/severity/confidence enums. Fingerprints are
  deterministic; missing line/column values stay absent and are never invented.
- Redaction of secrets and sensitive fields in logs, command metadata, and reports.
- SQLite storage with versioned migrations and repositories, including upsert by
  fingerprint so repeated runs update a finding rather than duplicating it.
- JSON (versioned schema) and self-contained HTML reports, rendered from the same
  persisted scan result as the terminal summary. Report export never re-runs a scan.
- Interactive menu limited to Web Application Pentest, Mobile Application
  Pentest, and Exit. Both assessment entries report `NOT_IMPLEMENTED` with the
  phase that will deliver them; no scan is simulated.
- Unit and integration tests (188), Ruff lint/format configuration, and CI for
  Windows and Linux on Python 3.11-3.13.

### Notes

- No scanner adapter (ZAP, MobSF, SAST, secrets, SCA) is implemented. Assessment
  commands exit with code 3 and state clearly that no scan was performed.
- The package name `securion-cli` and executable `securion` are provisional.
