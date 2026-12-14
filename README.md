# SecuriON

**Unified Web & Android Application Security Assessment CLI**

SecuriON is a cross-platform Python CLI that coordinates *authorized* security assessment of
web applications, APIs, Android applications, and their source code: external scanners plus
SecuriON-owned checks, with consistent scope management, a normalized finding model, evidence
handling, validation state, and HTML/JSON reporting.

> **Status: Phase 6 — reporting, evaluation and release (in progress).**
>
> **Implemented:** source-code assessment (Semgrep 1.189.0, built-in secret scanner,
> pip-audit 2.10.1), passive web assessment with scope enforcement and TLS
> inspection, an optional OWASP ZAP adapter (2.17.1, verified end-to-end), Android APK
> static analysis (built-in binary-manifest parser), Android Java/Kotlin source
> analysis, an optional MobSF adapter, HTML/JSON/SARIF export, a labelled evaluation
> harness, and scan comparison.
> **Not implemented:** ZAP's *active* scanner, bounded active web tests, Android runtime
> testing (Phase 5, deferred), and the engine manager (`setup`/`engines`/`update`). Those
> exit `3` with `NOT IMPLEMENTED`; nothing is simulated.

## Install

**From GitHub** (no ZIP download, no third-party package registry):

```bash
python -m pip install "git+https://github.com/OWNER/REPOSITORY.git"
securion --version
```

Replace `OWNER/REPOSITORY` with the repository you were given access to. A tagged
release can be pinned the same way: `"git+https://…@v0.2.0"`.

**From a checkout** (for development):

```bash
git clone https://github.com/OWNER/REPOSITORY.git
cd REPOSITORY
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux
source .venv/bin/activate

python -m pip install -e ".[dev]"
```

**Upgrade and uninstall:**

```bash
python -m pip install --upgrade --force-reinstall "git+https://github.com/OWNER/REPOSITORY.git"
python -m pip uninstall securion-cli
```

The package name is `securion-cli`; the command it installs is `securion`.

### Supported platforms

| | Supported |
| --- | --- |
| Python | 3.11, 3.12, 3.13 |
| Windows | 10, 11 |
| Linux | CI-covered (Ubuntu). Not manually verified on this machine |
| macOS | Not supported or tested |

`python -m securion` works as well as the `securion` console script, so the tool is
usable from an environment where the script directory is not on `PATH`.

### Engines are separate

Installing SecuriON does **not** install any security engine. They are separate tools
with their own runtimes and licenses, detected by `securion doctor` and never downloaded
for you:

```bash
python -m pip install semgrep pip-audit
```

MobSF and OWASP ZAP are optional too, and both are **servers**, not packages SecuriON
installs: run them separately, then pass `--mobsf` to `mobile scan` or
`--adapters zap --zap-url ...` to `web scan`.

## Quickstart

```bash
securion --version
securion doctor
securion config validate --file ./securion.yaml
securion                       # interactive menu (TTY only)
```

## Commands available now 

| Command | Purpose |
|---|---|
| `securion --help` | Full help and exit-code contract |
| `securion --version` | Version |
| `securion doctor` | Python, OS, package, config, database and adapter availability |
| `securion config validate --file PATH` | Validate a config file |
| `securion scope validate --file PATH` | Validate a scope/authorization file |
| **`securion code scan --path DIR`** | **Assess source code (Phase 2)** |
| **`securion web scan --url URL --scope FILE`** | **Assess a running web app (Phase 3)** |
| `securion web scan … --identities FILE` | Compare two authorised identities (WEB-B) |
| **`securion mobile scan --apk FILE`** | **Analyze an Android APK (Phase 4)** |
| **`securion mobile source --path DIR`** | **Analyze Android Java/Kotlin source (Phase 4)** |
| `securion scan list` | List persisted scans |
| `securion report show SCAN_ID` | Terminal summary from stored results |
| `securion report export SCAN_ID --format html\|json\|sarif\|pdf` | Export from stored results |
| `securion report compare BASELINE CURRENT` | What changed between two stored scans |
| `securion report demo` | Persist an empty demo scan and export it |
| `securion engines list` | Detect external engines; installs nothing |
| `securion engines info ENGINE` | Requirements, install method and official source |
| `securion setup --check` | Report which engines are present or missing |
| `securion setup ENGINE [--yes\|--dry-run]` | Install a pip engine after showing the plan |
| `securion setup --all [--yes\|--dry-run]` | Walk every engine |
| `securion update [--yes\|--dry-run]` | Update SecuriON itself |

Report export never launches a second scan: terminal output and exported reports are both
rendered from the same persisted result.

## External engines

```bash
securion engines list            # what is on this machine, table or --format json
securion engines info semgrep    # requirements and official source
securion setup --check           # exit 3 if anything required is missing
securion setup semgrep           # prints the exact pip command; installs nothing
securion setup semgrep --yes     # installs, then detects again to verify
securion setup --all --dry-run   # plan for every engine, installs nothing
securion setup gitleaks --from-url <official https URL> --checksum <published digest> --yes
```

Engines that ship as release binaries need the official URL and its published checksum
supplied by you. SecuriON will not guess either: an asset name changes per release, and
an unverified binary is not installed. The download is HTTPS-only and streamed, the
digest is checked while streaming, and a mismatch, a timeout or a connection drop leaves
nothing behind. The archive is refused if it would escape its install directory or
contain a link. Success is confirmed by detecting the engine again.

PDF export needs the optional extra: `python -m pip install "securion-cli[pdf]"`.
Without it, `--format pdf` exits 3 and prints that line. The extra carries fpdf2
(LGPL-3.0-only) and its font stack; every report is also available in HTML, JSON and
SARIF without it.

Detection comes first: an engine that is already usable is never reinstalled. Without
`--yes` nothing is installed — the command shows the argv, the official source and the
scope, then stops. `--dry-run` prints the same plan and exits without running anything.

Only pip-installable engines (Semgrep) can be installed by SecuriON. ZAP, MobSF,
Gitleaks, OSV-Scanner and ADB are separate tools distributed as release binaries or
services; `setup` reports their official source rather than downloading them. SecuriON
never elevates privileges, edits `PATH`, or changes a shell profile.

`securion update` updates SecuriON only. Engine updates need a separately approved
option and are not implemented.

## Comparing what two accounts can see

```bash
cp config/identities.example.yaml ./identities.yaml   # fill in two test accounts
securion web scan --url https://staging.example.test/ \
    --scope ./authorized-scope.yaml --identities ./identities.yaml
```

IDOR, BOLA and BFLA are one question: does identity B receive what belongs to identity A.
Answering it needs two accounts you are authorised to use, and the URLs to compare. Both
come from your file; SecuriON never invents an identifier or enumerates one.

It sends each URL with each identity and compares. Two identical responses where you
named the owner are reported as a shared object; a privileged path both identities reach
is reported as `needs_review`. A 500 is noted as a server error, not a finding.

The credential values are used to make the request and appear in no report, log or scan
record. Response bodies are compared by hash and never stored.

## Comparing two scans

```bash
securion report compare <baseline-scan-id> <current-scan-id>
securion report compare <baseline-scan-id> <current-scan-id> --format json --out ./delta
```

Identity is the finding fingerprint, the same key deduplication uses, so "the same
issue" means one thing across the product. The command exits `1` when something is new
since the baseline and `0` when nothing is, so it can gate a pipeline.

A finding whose line moved is a new fingerprint and appears as both resolved and new.
Comparing against a scan that did not finish is refused: its missing findings would
read as fixes. Engines that did not finish successfully are named with their status
(`zap (partial)`) for the same reason.

## Evaluating detection quality

```bash
python scripts/evaluate_corpus.py          # real engines
python scripts/evaluate_corpus.py --json report.json
```

This scores a hand-labelled corpus (`tests/fixtures/evaluation/`) and reports
precision, recall, F1 and false-positive rate per category. A metric with a zero
denominator is reported as `undefined`, never as 0% or 100%. Labels are written by
reading each fixture, never by copying scanner output.

The shipped corpus is twelve vulnerable/fixed pairs written to exercise rules that ship
in this repository. A perfect score on it is not an accuracy claim: a small hand-picked
fixture set cannot support one, and a clean scan does not prove a target is secure.

## Source-code assessment

```bash
# everything that applies to a codebase
securion code scan --path ./my-project

# pick groups, or name adapters directly
securion code scan --path ./my-project --checks secrets
securion code scan --path ./my-project --adapters semgrep,securion-secrets

# machine-readable
securion code scan --path ./my-project --format json
```

| Option | Effect |
|---|---|
| `--path DIR` | Source directory to assess (required) |
| `--profile` | `static` only. A network profile is rejected, not silently downgraded |
| `--checks` | Comma-separated groups: `sast`, `secrets`, `dependencies` |
| `--adapters` | Comma-separated adapter ids; overrides `--checks` |
| `--allow-advisory-network` | Consent to query a public vulnerability database |
| `--format` | `table` (default) or `json` |

Adapters:

| Adapter | Check | Engine | Network |
|---|---|---|---|
| `semgrep` | `sast` | Semgrep OSS | none |
| `securion-secrets` | `secrets` | built in | none |
| `pip-audit` | `dependencies` | pip-audit | **opt-in**, advisory database only |

Every finding carries the file, line and column the engine reported, its rule id,
engine name and version, severity, confidence and validation status. If an engine
does not report a location, the output says `Location unavailable` — a line number
is never invented. A check whose engine is absent is `NOT RUN`, never `PASS`.

Dependency analysis is off by default. It needs `--allow-advisory-network`, which
sends each dependency's name and version to a public advisory database and nothing
else. SecuriON never modifies your dependencies.

Reports are written to `<data-dir>/reports/<scan-id>/`: `index.html`,
`report.json`, `metadata.json`, and `raw/<adapter>/` with the engine's own output.

## Web assessment

```bash
securion web scan --url http://127.0.0.1:8000 --scope ./authorized-scope.yaml
securion web scan --url https://staging.example.test --scope ./scope.yaml --tls
securion web scan --url http://127.0.0.1:8000 --scope ./scope.yaml --source ./web-app
```

| Option | Effect |
|---|---|
| `--url URL` | Target URL (required) |
| `--scope FILE` | Authorization scope (**required**: no scope, no request) |
| `--profile` | `passive` (default) or `standard` |
| `--confirm-authorized` | Required for `standard`; never bypasses scope |
| `--tls` | Also assess TLS (https targets) |
| `--source DIR` | Also run SAST over the app's repository |
| `--adapters IDS` | Which engines to run, e.g. `securion-web-passive,zap` |
| `--zap-url URL` | Base URL of a running ZAP daemon (default `http://127.0.0.1:8080`) |
| `--zap-api-key KEY` | ZAP API key, if the daemon requires one |
| `--format` | `table` (default) or `json` |

What it checks, passively — it sends GET requests and changes no state:

- HSTS presence and lifetime, CSP presence plus `unsafe-inline` and wildcard sources
- `X-Content-Type-Options`, clickjacking protection, `Referrer-Policy`
- server technology and version disclosure
- session cookie `HttpOnly` / `Secure` / `SameSite`
- CORS wildcard, and the wildcard-plus-credentials combination
- TLS version, cipher, certificate expiry, hostname match and chain verification

### The scope gate is enforced, not advisory

Every request is authorized before a socket opens. **Every redirect hop is
re-authorized**, and a redirect to another host is refused rather than followed —
including a redirect toward a metadata address such as `169.254.169.254`. Request
budget, rate limit and duration limits come from the scope file, and a refused request
does not consume budget.

TLS verification is never disabled for client traffic. The TLS probe reads a
certificate a verifying client would reject using a separate, narrowly scoped context,
and reports `verified=False` with OpenSSL's own reason rather than claiming success.

### OWASP ZAP (optional)

```bash
securion web scan --url http://127.0.0.1:8000 --scope ./scope.yaml \
    --adapters zap --zap-url http://127.0.0.1:8080
```

ZAP is a separate **daemon**, not a package SecuriON installs. The adapter runs a
**passive** scan: it fetches the seed URL through ZAP and reads the alerts ZAP raises.
The active scanner is never enabled — it sends payloads and changes server state.

Scope is enforced in two places, because ZAP makes its own requests and SecuriON's
client cannot intercept them: the seed URL is checked by the policy gate before ZAP
sees it, and a ZAP context is loaded so the crawl stays on-site. A daemon that is not
running is a recorded `NOT RUN`, never a silent pass.

An engine or probe that could not run is reported `NOT RUN` with the reason, never as
a pass. A scan in which nothing ran exits `4`, not `0`.

## Android APK assessment

```bash
securion mobile scan --apk ./app-debug.apk
securion mobile scan --apk ./app.apk --checks manifest
securion mobile scan --apk ./app.apk --format json

# also run a local MobSF server (off by default; needs MOBSF_API_KEY)
securion mobile scan --apk ./app.apk --mobsf --mobsf-url http://127.0.0.1:8000

# Android source, Java/Kotlin
securion mobile source --path ./android-project
```

| Option | Effect |
|---|---|
| `--apk FILE` | APK to analyze (required). An `.aab` must be converted with bundletool first |
| `--profile` | `static` only |
| `--checks` | `manifest`, `secrets` |
| `--mobsf` | Also run MobSF. Requires a running server |
| `--mobsf-url URL` | MobSF base URL (default `http://127.0.0.1:8000`) |
| `--allow-remote-mobsf` | Consent to send the APK to a MobSF instance that is not on loopback |
| `--format` | `table` (default) or `json` |

Reads the APK's **compiled binary manifest** directly — no Java, no server, no
decompiler, and nothing from the archive is ever executed. It reports:

- `android:debuggable`, `usesCleartextTraffic` (and the pre-API-28 default),
  `allowBackup`
- exported activities, services, receivers and providers, including the
  pre-Android-12 default where a component with an intent filter is exported
- the absence of `android:permission` on an exported component
- `targetSdkVersion` age, and a missing target SDK
- sensitive permissions, as `informational` / `needs_review` — a permission is not
  a vulnerability, so a reviewer decides
- committed credentials in packaged text files, with the value never recorded

Every finding points at `AndroidManifest.xml` with the line number taken from the
compiled manifest. An exported launcher activity is not reported: every app has one.

### MobSF (optional)

MobSF is a separate **server**, not a package SecuriON installs. `--mobsf` uploads the
APK to it and normalizes its JSON report into the same finding model. The upload goes
to loopback only; sending an APK to another host requires `--allow-remote-mobsf`,
because an APK is the application's own code. If MobSF is not running, the adapter is
recorded as `NOT RUN` with the reason and the scan is reported `partial` — the
built-in findings are never lost.

### Android source

`mobile source` runs a Java/Kotlin rule pack (`src/securion/rules/android/security.yaml`) through
Semgrep over a source tree and reports file, line and column for each finding. The
manifest is not analyzed here: the APK command already does that from the compiled
manifest, and two engines reporting one issue would double-count it.

**Scope of these results.** APK static analysis says nothing about the application's
backend, its runtime behaviour, or any server-side issue. That limitation is written
into every report. `mobile runtime` is `NOT IMPLEMENTED`: device-assisted testing
needs an emulator or authorized device, which is Phase 5.

## Interactive menu

The interactive home screen has exactly three choices:

```
[1] Web Application Pentest
[2] Mobile Application Pentest
[0] Exit
```

API, source-code, dependency and secrets capabilities live *inside* those two workflows, not as
separate menu entries. Both entries currently report `NOT IMPLEMENTED` with the phase that will
deliver them. The menu is shown only on a TTY; otherwise `--help` is printed.

## Global options

| Option | Effect |
|---|---|
| `--no-color` | Disable colour and Unicode glyphs; plain ASCII output |
| `--quiet`, `-q` | Suppress the wordmark and decorative output |
| `--verbose`, `-v` | Verbose logging |
| `--no-banner` | Suppress the wordmark only |
| `--version`, `-V` | Print the version and exit |

Placement matters: global options go **before** the subcommand
(`securion --no-color doctor`, not `securion doctor --no-color`). `NO_COLOR` and
`FORCE_COLOR` are honoured. Redirected or piped output is always plain ASCII with
no escape sequences and no banner, so JSON stays machine-readable.

Status is always rendered as a word (`DONE`, `NOT RUN`, `ERROR`, `PARTIAL`)
alongside any colour, so a check that never ran can never be mistaken for a pass
on a monochrome terminal. Progress animation is not implemented yet: Phase 1 runs
no engine, and the design forbids animating work that is not happening.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; no confirmed findings (does not mean secure) |
| 1 | One or more findings |
| 2 | Invalid arguments, configuration, or scope |
| 3 | Required dependency missing, unsupported environment, or not implemented |
| 4 | Scanner execution error or incomplete run |
| 5 | Interrupted / cancelled |
| 6 | Internal error |

## Safety

Only scan systems you own or are explicitly authorized to assess. SecuriON requires explicit
authorization and a bounded scope before any active test, defaults to safe/passive behaviour,
and never runs destructive, denial-of-service, brute-force, or data-exfiltration tests. Evidence
is redacted by default and sensitive evidence is excluded from exports.

A clean scan does not prove an application is secure. See
[`securion-blueprint/SecuriON_V2/docs/THREAT_MODEL_AND_SAFETY.md`](securion-blueprint/SecuriON_V2/docs/THREAT_MODEL_AND_SAFETY.md).

## Documentation

The product specification lives in [`securion-blueprint/`](securion-blueprint/). [`SecuriON_V2/`](securion-blueprint/SecuriON_V2/) is the current one; [`SecuriON_V1/`](securion-blueprint/SecuriON_V1/) is kept for history:


- [`docs/PRD.md`](securion-blueprint/SecuriON_V2/docs/PRD.md)
- [`docs/ARCHITECTURE.md`](securion-blueprint/SecuriON_V2/docs/ARCHITECTURE.md)
- [`docs/SECURITY_TEST_MATRIX.md`](securion-blueprint/SecuriON_V2/docs/SECURITY_TEST_MATRIX.md)
- [`docs/CLI_AND_DATA_CONTRACTS.md`](securion-blueprint/SecuriON_V2/docs/CLI_AND_DATA_CONTRACTS.md)
- [`docs/CLI_UX_SPEC.md`](securion-blueprint/SecuriON_V2/docs/CLI_UX_SPEC.md)
- [`docs/IMPLEMENTATION_PLAN.md`](securion-blueprint/SecuriON_V2/docs/IMPLEMENTATION_PLAN.md)
- [`docs/QUALITY_AND_EVALUATION.md`](securion-blueprint/SecuriON_V2/docs/QUALITY_AND_EVALUATION.md)
- [`docs/THREAT_MODEL_AND_SAFETY.md`](securion-blueprint/SecuriON_V2/docs/THREAT_MODEL_AND_SAFETY.md)
- [`docs/ADR.md`](securion-blueprint/SecuriON_V2/docs/ADR.md)
- [`docs/REFERENCES.md`](securion-blueprint/SecuriON_V2/docs/REFERENCES.md)

Release status: [`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md) gives the phase-by-phase verdict, what was verified and how, and what is not implemented. Licences: [`docs/THIRD_PARTY_LICENSES.md`](docs/THIRD_PARTY_LICENSES.md). Engine prerequisites: [`docs/ENGINE_SETUP_MATRIX.md`](docs/ENGINE_SETUP_MATRIX.md).

Implementation notes: [`docs/PHASE1_NOTES.md`](docs/PHASE1_NOTES.md), [`docs/PHASE2_NOTES.md`](docs/PHASE2_NOTES.md), [`docs/PHASE3_NOTES.md`](docs/PHASE3_NOTES.md), [`docs/PHASE4_NOTES.md`](docs/PHASE4_NOTES.md), [`docs/PHASE6_NOTES.md`](docs/PHASE6_NOTES.md). Architecture decisions taken during implementation: [`docs/ADR_IMPLEMENTATION.md`](docs/ADR_IMPLEMENTATION.md).

V2 planning: [`docs/V1_IMPLEMENTATION_AUDIT.md`](docs/V1_IMPLEMENTATION_AUDIT.md) records what the code actually implements, with evidence, and [`docs/V2_GAP_MATRIX.md`](docs/V2_GAP_MATRIX.md) maps every V2 requirement to its real status. Both are conservative: a capability is "implemented" there only when a source file and a test prove it.

## Development

```bash
python -m pytest          # unit tests
python -m ruff check .    # lint
python -m ruff format .   # format
```

## License

MIT — see [LICENSE](LICENSE).
