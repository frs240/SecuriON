# SecuriON

Cross-platform Python CLI for **authorized** security assessment of web applications
and Android apps: it coordinates established scanners (OWASP ZAP, Semgrep, MobSF,
pip-audit) and its own checks behind one scope model, one finding model and one report.

> **Do not scan systems you are not authorized to test.** SecuriON refuses any network
> action without a scope file and never runs destructive, denial-of-service,
> brute-force or data-exfiltration tests.
>
> A clean scan does not prove a target is secure.

## Install

```bash
python -m pip install "git+https://github.com/frs240/SecuriON.git"
securion --version
```

Optional PDF export: `python -m pip install "securion-cli[pdf]"`.

| | Supported |
| --- | --- |
| Python | 3.11, 3.12, 3.13 |
| Windows | 10, 11 |
| Linux | CI-covered (Ubuntu) |
| macOS | Not supported or tested |

Upgrade: `pip install --upgrade --force-reinstall "git+…"` · Uninstall: `pip uninstall securion-cli`.

## Quickstart

```bash
securion doctor                     # what is installed and usable
securion code scan --path ./repo    # source code: SAST, secrets, dependencies
securion web scan --url https://staging.example.test --scope ./scope.yaml
securion mobile scan --apk ./app.apk
securion mobile source --path ./android-project
securion report show <scan-id>      # terminal summary from stored results
securion report export <scan-id> --format html|json|sarif|pdf
```

Engines are **separate tools** and are never installed for you. `securion doctor`
reports which are present, `securion engines list` lists all six with their official
source, and `securion setup semgrep --yes` installs the one engine that ships as a pip
package. Nothing is downloaded without `--yes`, and no privilege is ever elevated.

## Commands

| Command | Purpose |
|---|---|
| `securion` | Interactive menu (TTY only): Web Pentest, Mobile Pentest, Exit |
| `securion doctor` | Python, OS, config, database and engine availability |
| `securion engines list\|info` | Detect engines; requirements and official source |
| `securion setup --check\|<engine>\|--all` | Report or install engines, with consent |
| `securion update` | Update SecuriON itself |
| `securion code scan --path DIR` | Source code: `--checks sast,secrets,dependencies` |
| `securion web scan --url URL --scope FILE` | Passive web assessment |
| `securion mobile scan --apk FILE` | Android APK static analysis |
| `securion mobile source --path DIR` | Android Java/Kotlin static analysis |
| `securion scan list` · `report show\|export\|compare` | Stored results and deltas |
| `securion config validate` · `scope validate` | Validate configuration |

Run any command with `--help` for its options. Reports go to
`<data-dir>/reports/<scan-id>/` (`index.html`, `report.json`, `metadata.json`, `raw/`).

## What each assessment does

**Source code** — Semgrep with SecuriON's rule packs (SAST), a built-in secret
scanner, and pip-audit for dependencies (opt-in: it sends package names and versions
to a public advisory database, and nothing else). Every finding carries the file,
line and column the engine reported; a location is never invented. Dependency
analysis never modifies your dependencies.

**Web** — passive only. It sends GET requests and changes no state: HSTS, CSP,
`X-Content-Type-Options`, clickjacking, `Referrer-Policy`, banner disclosure, cookie
flags, CORS, TLS configuration, plus a set of configuration and injection-indicator
checks. An engine or probe that could not run is `NOT RUN` with the reason, never a
pass.

The scope gate is enforced, not advisory. **Every redirect hop is re-authorized**, so
a redirect to another host — including a metadata address such as `169.254.169.254` —
is refused rather than followed. Budget, rate limit and duration come from the scope
file, and a refused request does not consume budget. TLS verification is never
disabled for client traffic.

**Android APK** — reads the *compiled* binary manifest directly: no Java, no server,
no decompiler, and nothing from the archive is executed. Reports `debuggable`,
cleartext traffic, `allowBackup`, exported components without a permission,
target-SDK age, sensitive permissions (as `needs_review`: a permission is not a
vulnerability), unverified deep links, the network security config the manifest names,
committed credentials, and the Gradle dependency inventory.

**Owning a URL is not owning the backend.** APK analysis says nothing about the
server it talks to. That limitation is written into every report.

## Two things that need input from you

**Comparing two accounts** (IDOR/BOLA/BFLA). SecuriON cannot invent credentials, so
you supply two accounts you are authorized to use:

```bash
cp config/identities.example.yaml ./identities.yaml   # fill in two test accounts
securion web scan --url https://staging.example.test/ \
    --scope ./authorized-scope.yaml --identities ./identities.yaml
```

It sends the URLs you list with each identity and compares. An identifier is never
guessed or enumerated. Credential values appear in no report, log or scan record, and
response bodies are compared by hash and never stored.

**Finding the target.** `--url` and `--scope` are always required for a web scan; the
scope file is the authorization record, and `config/authorized-scope.example.yaml`
shows the shape. Copy it outside version control and fill in the real engagement.

## Evaluating detection quality

```bash
python scripts/evaluate_corpus.py
```

Scores a hand-labelled corpus (precision, recall, F1, false-positive rate per
category). A metric with no denominator is reported `undefined`, never 0% or 100%.
The shipped corpus is twelve vulnerable/fixed pairs written for the rules in this
repository — a perfect score on it is **not** an accuracy claim.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; no findings (does not mean secure) |
| 1 | Findings present |
| 2 | Invalid arguments, configuration or scope |
| 3 | Dependency missing, unsupported environment, or not implemented |
| 4 | Engine error or incomplete run |
| 5 | Cancelled |
| 6 | Internal error |

Status is always a word (`DONE`, `NOT RUN`, `ERROR`) as well as a colour, so a check
that never ran cannot be mistaken for a pass. Redirected output is plain ASCII with
no escape sequences, so `--format json` stays machine-readable.

## Not implemented

Stated plainly, and never simulated — each of these exits `3` with `NOT IMPLEMENTED`:
ZAP's active scanner, bounded active web tests, authentication *flows*, API security
(WEB-F), business logic (WEB-H), Android runtime/device testing (Phase 5, deferred),
and CVE matching for Android dependencies.

## Documentation

- [`docs/RELEASE_READINESS.md`](docs/RELEASE_READINESS.md) — what is verified, how, and what is not
- [`docs/RELEASING.md`](docs/RELEASING.md) — release and PyPI publication steps
- [`docs/ENGINE_SETUP_MATRIX.md`](docs/ENGINE_SETUP_MATRIX.md) — engine prerequisites and official sources
- [`docs/THIRD_PARTY_LICENSES.md`](docs/THIRD_PARTY_LICENSES.md) — dependency licence inventory
- [`docs/V1_IMPLEMENTATION_AUDIT.md`](docs/V1_IMPLEMENTATION_AUDIT.md) — what the code implements, with evidence
- [`docs/V2_GAP_MATRIX.md`](docs/V2_GAP_MATRIX.md) — every specification requirement and its real status
- [`docs/ADR_IMPLEMENTATION.md`](docs/ADR_IMPLEMENTATION.md) — design decisions
- [`securion-blueprint/`](securion-blueprint/) — the product specification this implements

## Development

```bash
python -m pytest              # 1200+ tests, engine-dependent ones skip when absent
python -m ruff check .        # lint
python -m ruff format .       # format
python scripts/check_push_safety.py   # no credential-shaped literal anywhere in history
```

## License

MIT — see [LICENSE](LICENSE). Third-party engines are separate tools under their own
licences; SecuriON bundles none of them.
