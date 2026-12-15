# Changelog

All notable changes to SecuriON are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] - 2026-12-15

### Fixed — an engine installed on Windows reported NOT RUN with `pysemgrep` missing

A real transcript: `mobile source --path <Android project>` returned `Status: ERROR`,
zero findings, and

```
Android source analysis unavailable: semgrep --version exited 127:
executing pysemgrep failed: run "pysemgrep" "--version": No such file or directory
```

`semgrep.exe` is a launcher that resolves `pysemgrep` **by name**. SecuriON found the
launcher correctly — it searches the per-user Scripts directory itself — but handed the
child process the inherited `PATH`, which on that machine did not contain that
directory. The launcher then could not find its own sibling.

`SafeRunner` now prepends the script directories it already knows about to the child's
`PATH`. The credential allowlist is unchanged; only the search path widens. Verified on
the same project with the directory removed from `PATH`: the scan goes from `ERROR` /
zero findings to `DONE` with two findings, and SAST behaves the same.

### Added — arrow-key menu, and a generated scope for a first web scan

- **The menu is navigable with the arrow keys.** `questionary` is now a core dependency,
  because the guided path is the documented way to start the tool. Typing a digit still
  works, and a terminal that cannot render the prompt falls back to a typed question.
  Two outcomes that used to share a `None` return — *the user cancelled* and *this
  terminal cannot prompt* — are now distinct; conflating them made a piped session
  reprint the menu instead of asking for input.
- **`[1] Web` writes a scope when you have none.** It asks whether you own the target or
  are authorized to test it, who authorizes, and why, then writes a scope covering that
  one host, for eight hours, at one request per second, in the data directory — not the
  working directory, where it would follow you into the next project. No consent, no
  file. The document is validated by the real `Scope` model before it is written, so an
  unusable scope never reaches disk.
- **A `file://` URL is refused with the command that works.** That was the case in the
  transcript; the message now names `securion code scan --path`.
- **`scripts/fix_path.py`** reports, and on `--apply` fixes, a per-user Scripts
  directory missing from `PATH` — the other reason `securion` was not recognised after a
  successful install. It touches only the user `PATH`, never the machine-wide one, and
  needs no administrator rights.

## [0.2.2] - 2026-12-15

A user installed 0.2.2 successfully and still got `securion is not recognized` on the
next line: pip printed the "installed in ... which is not on PATH" warning, the package
was present, and `python -m securion --version` answered 0.2.2. The missing step was
that Windows hands each process the `PATH` it had at startup, so adding the directory
does not reach any terminal that is already open — including the one that just ran the
command. The README now leads with the module form, which needs no `PATH` change, and
says plainly to close every terminal and open a new one before trying `securion` again.

### Documentation — the Windows `PATH` step says to reopen the terminal


### Added — the interactive menu actually runs an assessment

The menu has been there since Phase 1, but choosing `[1]` or `[2]` printed
`NOT IMPLEMENTED` and returned, while `web scan` and `mobile scan` had worked for two
releases. The guided path was the only part of the tool that reported nothing happening;
it now does what the specification (`CLI_UX_SPEC §3.1`, `§3.3`) asks for.

- **`[1] Web`** asks for a URL and a scope file, then calls `web_scan.execute` — the same
  service as the command. It refuses to run without a scope file that already exists,
  because a prompt is not an engagement record. Verified against a local server: five
  passive findings, exit 1, back to the menu.
- **`[2] Mobile`** asks APK or Android project, then calls `mobile_scan.execute` or
  `execute_source`. Verified on the insecure APK fixture (nine findings) and on a Java
  source tree (exit 1). A missing APK is rejected with exit 2 by the service's own
  validation, not by a second copy of the rules.

The wizard collects arguments; it does not re-implement validation, the scope gate or
the exit-code mapping. That is deliberate: a hand-written parallel path is how the
guided flow would end up more permissive than the command.

### Documentation

The README was restructured around the common path — install, start, scan, reports —
with the safety boundaries and exit codes kept in full. Every command in it was run
while writing it: `code scan --checks sast,secrets,dependencies` is the real group list,
`setup --check` really exits 0 or 3, and the menu is the menu this version prints.

## [0.2.1] - 2026-12-15

Everything here was already in `main` and none of it reached users, because 0.2.0 was
the only version on PyPI. Two of the three are things a first-time user hits within a
minute of installing.

### Fixed — `pip install "securion-cli[engines]"` installed no engine

0.2.0 was published without the `engines` extra, so pip answered
`WARNING: securion-cli 0.2.0 does not provide the extra 'engines'` and installed nothing
extra. The README tells people to run that command to get Semgrep and pip-audit, so the
first instruction a new user follows did not do what it said. The extra is now declared,
and the release workflow reads the wheel's own `METADATA` — `Provides-Extra` and the
matching `Requires-Dist` — before uploading. That check fails on the artifact that
shipped 0.2.0.

### Fixed — the console script discarded the exit code

`[project.scripts]` pointed at `securion.main:app`, the bare Typer application. pip's
console script is `sys.exit(target())`, and a Typer app returns `None`, which pip turns
into `1`: a usage error exited 1 instead of 2, and an internal error 1 instead of 6. Only
`python -m securion` — which goes through `securion.cli:main` — honoured the documented
contract, so the two ways to launch the same tool disagreed, and the installed one was
the wrong one. The entry point is now `securion.cli:main`. The release workflow exercises
the installed console script and asserts its exit code, because it previously ran only
the module form and could not have caught this.

### Fixed — an engine installed by pip was reported MISSING

`pip install` has two script destinations. Into a virtualenv, a console script lands
beside `python`. Into a system interpreter whose site-packages is not writable — the case
where pip prints "Defaulting to user installation because normal site-packages is not
writeable" — it lands in the per-user directory: `%APPDATA%\Python\Python3XX\Scripts` on
Windows, `~/.local/bin` elsewhere, neither beside `python` nor on `PATH`. SecuriON
searched PATH and the interpreter's own directory only, so a just-installed Semgrep was
reported `MISSING` and every SAST check returned `NOT RUN`. `find_executable` in
`core/subprocess.py` is now the single lookup for `SafeRunner.resolve`, `engines.detect`
and `doctor`, so a status and a run cannot disagree.

### Documentation

The README now says how to start the menu, which it had never said: the command
(`securion`, not the package name `securion-cli`), the menu itself, and plainly that both
entries are placeholders that print `NOT IMPLEMENTED` — the direct commands are what run.
It also names the two script destinations and the one-line PowerShell that puts the
per-user directory on `PATH`.


## [0.2.0] - 2026-12-14

Phase 6 reporting and evaluation, the V2 provenance/coverage/engine-manager work,
and the fixes a release build exposed. The minor version moves because exit codes
changed: a command that previously exited `0` on failure now returns its documented
code, which can break a pipeline that was silently passing.

Phase 5 (Android runtime, ADB) is deferred and is not part of this release.

### Added — two-identity access-control comparison (WEB-B)

`securion web scan --identities FILE` sends the operator's URLs with two authorised
identities and reports what differs: a shared object (IDOR/BOLA) or a privileged path
both reach (BFLA). An identifier is never guessed or enumerated, credential values and
response bodies never reach a report, and a 500 on the second identity is recorded as a
server error rather than a finding. Verified end to end against a local server.

### Fixed — credential-shaped literals that blocked the first push

GitHub push protection rejected the first push: two test files held a complete Slack
token and a complete AWS key id. GitHub scans every commit, so a `.gitignore` entry
would not have helped — the literal had to leave the source, including from history.
The values are now assembled from fragments in `tests/fixtures/fake_credentials.py`,
and `tests/unit/test_no_committed_secrets.py` runs GitHub's own shapes over every text
file that will be pushed. The CI secret scan no longer looks only in `src/`, which is
what let the fixtures hold the tokens in the first place.

### Added — the remaining release items

- **Release-binary engine installation** with checksum verification:
  `securion setup <engine> --from-url <https URL> --checksum <digest> --yes`. HTTPS
  only, streamed and hashed while streaming, archive-escape and link refusal, and
  nothing left behind on any failure.
- **PDF export** (`--format pdf`) as an optional `[pdf]` extra. Rendered from the same
  persisted scan as the other formats, with the coverage table and an explicit
  "incomplete" line when a check did not finish.
- **PyPI publishing** through Trusted Publishing (OIDC, no stored token), with PEP 639
  licence metadata. The publisher still has to be configured once by the owner; the
  project name was unclaimed when this was written.
- **Web checks** for WEB-A (password over HTTP, CSRF token, cache control, cookie
  prefix, default-credential notice), WEB-D (inline handlers against the CSP, sniffable
  JSON) and WEB-G (mixed content, directory listing, exposed config). A web scan now
  runs 22 checks per response.
- **Android checks** for MOB-D (the network security config the manifest names),
  MOB-F (unverified deep links, custom schemes, `grantUriPermissions` pass-on) and
  MOB-I (Gradle dependency inventory: dynamic versions, snapshots, cleartext and
  shut-down repositories).

### Added — V2 provenance, coverage and engine manager

- **Finding provenance** (`models/provenance.py`, `core/provenance.py`): every
  finding carries the engine, engine version, rule id and name, the engine's own
  severity and confidence, the detection method, the target, the profile, the
  observation time and the raw artifact. Stamped by the orchestrator on all four
  paths, excluded from the fingerprint so an engine upgrade does not make every
  finding look new.
- **Coverage table** (`reporting/coverage.py`): one row per engine run in the JSON
  and HTML reports, with a status that never calls a skipped check a pass. `partial`,
  `timeout` and `error` are ERROR; zero checks is incomplete, not clean.
- **Engine detection** (`securion engines list|info`): the six V2.1 engines, the V2.1
  status vocabulary, and no claim that an absent engine is usable.
- **`securion setup --check`**: read-only; exits 3 when a required engine is missing.
- **`securion setup <engine>` and `--all`**: consent-gated pip installation, plans
  shown before consent, `--dry-run` executes nothing, success verified by detecting
  the engine again rather than trusting an exit code. Release-binary engines report
  their official source and are not downloaded.
- **`securion update`**: updates `securion-cli` only. No engine-update flag exists,
  because V2.1 §3 requires separate approval for that.
- **Setup registry** (`engines/registry.py`): advisory JSON cache, revalidated on
  every detection, with no field that could hold a credential.

### Fixed — every command exited 0

`cli.main()` ran Click with `standalone_mode=False` and discarded the returned value.
In that mode Click *returns* the exit code instead of calling `sys.exit`, so every
invocation returned `0`. `securion api scan` printed `NOT IMPLEMENTED` and exited **0**;
so did `mobile runtime` and a missing required option. A pipeline would have read
success. `typer.testing.CliRunner` never sees this — it reads the exit code from the
exception Typer raises — so only running the installed program showed it.

The wrapper now uses `standalone_mode=True`, so Click's own semantics apply (usage
error 2), and maps anything that escapes: cancelled 5, unexpected error 6.
`tests/integration/test_cli_process.py` runs the module as a subprocess and asserts the
real process codes.

### Fixed — a missing engine reported the wrong exit code

A scan where nothing ran because an engine was absent exited `4` (`ENGINE_ERROR`),
which tells the user to look for a bug. The documented contract reserves `3`
(`MISSING_DEPENDENCY`) for exactly this and `4` for an engine that ran and failed.
`_scan_exit_code` now derives the code from the recorded tool runs: findings → `1`,
completed → `0`, cancelled → `5`, every run `NOT_RUN` → `3`, anything else → `4`.
Verified against a fresh install with Semgrep absent: exit `3`, run recorded
`semgrep not_run`. The test that had pinned the wrong value was corrected.

### Fixed — packaging: installed builds were broken

Three faults meant every path except an editable checkout produced a SecuriON that
could not run or could not scan. All were found by building a wheel and installing it
into an empty virtual environment, then running it:

- **`.gitignore` ignored the redaction module.** The pattern `evidence/` was unanchored,
  so it matched `src/securion/evidence/`. The module was never committed: a fresh clone
  had no `securion.evidence`, and `securion --version` failed with
  `ModuleNotFoundError`. Runtime data directories are now anchored (`/evidence/`).
- **The Semgrep rule packs were not in the wheel.** They lived at the repository root and
  were resolved with `Path(__file__).parents[3] / "rules"`, which a wheel does not ship.
  An installed SecuriON had no rule pack at all, so SAST would report `NOT_RUN` with
  "rule pack not found" on every machine. Both packs now live inside the package
  (`securion/rules/`) and are located with `importlib.resources`.
- **Rule ids depended on the installation path.** With the pack inside the package,
  Semgrep prefixed `check_id` with the package path and the strip took only the first
  `securion.` occurrence, leaving
  `securion.rules.python.securion.python.sql-injection.string-concat`. The rule id, and
  so the fingerprint, changed per machine. It now takes the text after the last
  `securion.`.

Verified by installing the wheel into a clean venv with Semgrep and running real scans:
3 findings with clean rule ids on the vulnerable fixture, and 13 on the Android fixture.

### Added — `python -m securion`

The package is runnable as a module, so the CLI works where the console-script
directory is not on `PATH`. Four packaging tests now cover `-m`, the entry point, the
rule packs' presence and their content.

### Added — release artifacts and checks

- `.github/workflows/release.yml`: on a `v*` tag, build the wheel and sdist, run
  `twine check`, assert the tag matches the package version, assert each artifact ships
  both rule packs and the redaction module, install the wheel into an empty environment
  and run the CLI there, then attach the artifacts to the GitHub release. PyPI
  publication is deliberately not attempted: it needs the owner's trusted-publisher
  setup.
- `.github/workflows/ci.yml`: a `packaging` job (build, content check, clean install)
  and a `dependency-audit` job that audits a clean wheel install rather than the
  development environment, which also carries the engines' own dependencies.
- `scripts/license_inventory.py` and `docs/THIRD_PARTY_LICENSES.md`: the licence
  inventory is generated from installed package metadata, not typed by hand.
- `docs/ENGINE_SETUP_MATRIX.md`: per-engine source, prerequisite, tested version and
  absent behaviour, with real output.
- `docs/RELEASE_READINESS.md`: the phase-by-phase verdict with every check and its
  result, and an explicit list of what is not implemented.

### Added — V2 audit and gap matrix

- `docs/V1_IMPLEMENTATION_AUDIT.md`: what the code implements, with the file, test and
  command behind every claim. It records the two planned substitutions (built-in secret
  scanner for Gitleaks, pip-audit for OSV-Scanner) and the deferred ADB work.
- `docs/V2_GAP_MATRIX.md`: every V2 Web, Android, provenance, coverage and Engine
  Manager requirement mapped to its real status.

### Added — Phase 6 (in progress): reporting and evaluation

- **SARIF 2.1.0 export**: `securion report export SCAN_ID --format sarif`. Findings
  carry their rule id, level, message, properties and a one-based region; a location
  with no line number omits the region rather than inventing one. Rules are declared
  once each in `tool.driver.rules`.
- **Evaluation harness** (`securion.evaluation`): precision, recall, F1 and
  false-positive rate per category against a labelled corpus. A metric with a zero
  denominator is reported as `None`, never as 0 or 100%; the report carries the
  corpus limitation with the numbers.
- **Labelled corpus** at `tests/fixtures/evaluation/`: 12 vulnerable/fixed pairs
  covering injection, insecure deserialization, cryptography, TLS, debug mode, path
  traversal, XSS and three secret types. Labels are written by reading the fixture,
  never by copying scanner output. `scripts/evaluate_corpus.py` runs it against the
  real adapters.
- **Scan comparison**: `securion report compare BASELINE CURRENT` shows what is new,
  resolved, persisted and which severities moved. Identity is the finding
  fingerprint. It exits `1` when something is new so it can gate a pipeline, and
  refuses to compare against a scan that did not finish — its silences would read as
  fixes.

### Fixed — Phase 6

- The generic-credential rule matched `PASSWORD = "..."` but not
  `DATABASE_PASSWORD = "..."`: `\b` cannot sit between `_` and `P`. The evaluation
  corpus caught this on its first run; the anchor now only rejects a keyword that
  continues a longer word.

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
