# Changelog

All notable changes to SecuriON are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added — Phase 3 completed: OWASP ZAP adapter

- `securion.adapters.zap`: passive web assessment through a running ZAP daemon,
  selected with `--adapters zap` and pointed at it with `--zap-url`. ZAP's alerts are
  normalized into the same finding model as every other engine, and its raw alert JSON
  is kept for traceability.
- Verified end-to-end against ZAP 2.17.1 on Java 21: four real alerts (missing CSP,
  missing anti-clickjacking header, missing `X-Content-Type-Options`, server version
  disclosure) with correct severities, and `NOT RUN` for a target the scope forbids.
- The active scanner is never enabled by this adapter: it sends payloads and changes
  server state, which belongs to the bounded active-testing work.

### Fixed

- ZAP `setContextInScope` needs `booleanInScope`; without it ZAP answers 400 and a scan
  would run unscoped — the failure the call exists to prevent.
- Context creation is now idempotent: a second scan hit `400 already_exists`, so the
  adapter checks `contextList` first.
- Passive scanning is asynchronous. Reading alerts immediately after `accessUrl`
  returned zero findings for a target ZAP had raised five against; the adapter now
  waits on `recordsToScan`, bounded by `scan_timeout`.
- ZAP sends `risk` as a word with `riskcode` empty, so mapping only the numeric field
  left every finding `severity: unknown`. Both spellings are accepted now.
- An adapter configured with `--zap-url` was pointed at that endpoint for *planning*
  while a fresh instance on the default port did the *running*, so the scan reported
  "not reachable" against a daemon that was up.

### Added — Phase 4: Android APK static analysis

- Built-in parser for Android's compiled binary XML (`AndroidManifest.xml`), so a
  manifest review needs no Java, no server and no decompiler, and works offline.
- `parse_manifest_bytes` accepts either the compiled form from an APK or the source
  XML from a repository, and reports `AndroidManifest.xml` with a line number
  whenever the compiled manifest supplies one.
- Manifest checks: debuggable, cleartext traffic (explicit and the pre-API-28
  default), exported activities/services/receivers/providers including the
  pre-Android-12 intent-filter default, exported components without a permission,
  allowBackup, target SDK age and absence, and sensitive permissions as
  `informational`/`needs_review`.
- APK archive safety: path traversal, decompression bombs, entry-count and total-size
  caps, and a required manifest — all checked before a byte is read.
- Secret sweep over packaged text entries, reusing the Phase 2 scanner through a new
  public `scan_text`, with the same guarantee that the matched value is never recorded.
- `securion mobile scan --apk FILE [--checks manifest,secrets] [--format]`.
- MobSF adapter: REST client to a local MobSF server (`--mobsf`, `--mobsf-url`).
  Optional and off by default. The APK is only sent to loopback unless
  `--allow-remote-mobsf` is given, because an APK is the application's own code. An
  unreachable server is a recorded `NOT RUN` with the reason; findings from the
  built-in analysis are preserved and the scan is reported `partial`.
- Android source analysis: `securion mobile source --path DIR` runs a Java/Kotlin
  rule pack (`rules/android/security.yaml`) through Semgrep, reporting the file, line
  and column for each finding.
- Ground truth: the APK fixture is built by `aapt2` (an independent implementation of
  the same format) and tests assert the parser agrees with `aapt2 dump` on package
  name, SDK levels, permissions, component counts and source line numbers.
- `scripts/build_android_fixtures.py` regenerates the fixture from an Android SDK.

### Fixed

- The terminal summary folded long locations mid-value (`AndroidManifest.xml:20`
  wrapping to `XML:2` + `0` on an 80-column terminal). Findings now render as
  blocks, so a path is never split. This affected every adapter.
- An adapter's `raw_artifacts` were dropped when the orchestration result was built
  around its outcome, so the raw summary was written and then abandoned in the
  staging directory.
- Raw artifacts were filed under the staging directory's name
  (`raw/__pending_raw__/`) when an adapter wrote straight into it rather than into a
  per-adapter sub-directory.

### Notes

- MobSF requires a separate running server; SecuriON never installs or launches it.
  `doctor` reports whether one is reachable. `mobile runtime` remains `NOT IMPLEMENTED`
  because no emulator image was available to exercise it against.
- See `docs/PHASE4_NOTES.md` for the limitations that remain.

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
