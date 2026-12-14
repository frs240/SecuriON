# V2 gap matrix

Every item in `V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md` and
`V2_GITHUB_DISTRIBUTION_AND_ENGINE_MANAGER.md`, mapped to what the code actually does.
Statuses are the V2 vocabulary: `IMPLEMENTED_AND_TESTED`, `IMPLEMENTED_NOT_FULLY_TESTED`,
`PARTIAL`, `PLANNED`, `UNSUPPORTED`, `BLOCKED`.

Evidence for every "implemented" line is a source file plus a test file, listed in
`docs/V1_IMPLEMENTATION_AUDIT.md`. A category is not a capability: the statuses below are
per check, and a category heading is only as complete as its weakest unimplemented line.

**Updated 2026-12-14.** Phases 1-4, 6 and the V2 provenance, coverage and engine-manager
work are reflected here as they stand. Phase 5 (Android runtime, ADB) is deferred at the
user's instruction and is not counted against the release.

## 1. Web coverage (WEB-A … WEB-H)

| Check | Status | Engine / method | Notes |
| --- | --- | --- | --- |
| WEB-A authentication flow | PLANNED | manual-assisted | No test accounts, no auth workflow modelling |
| WEB-A session cookie flags | IMPLEMENTED_AND_TESTED | SecuriON (passive) | `net/checks.py` reads `Secure`/`HttpOnly`/`SameSite` off a response |
| WEB-A password over plain HTTP | IMPLEMENTED_AND_TESTED | SecuriON (passive) | `net/web_checks.py`; fires only on an HTTP response containing a password field |
| WEB-A CSRF token on a POST form | IMPLEMENTED_AND_TESTED | SecuriON (passive) | flags a POST form with hidden fields and no token-shaped field, as `needs_review` |
| WEB-A authenticated response caching | IMPLEMENTED_AND_TESTED | SecuriON (passive) | session-like cookie without `Cache-Control: no-store` |
| WEB-A `__Host-` cookie prefix | IMPLEMENTED_AND_TESTED | SecuriON (passive) | `informational`: hardening, not a vulnerability |
| WEB-A default-credential notice | IMPLEMENTED_AND_TESTED | SecuriON (passive) | reports that a page advertises a default; never tests the credential |
| WEB-A account enumeration | PLANNED | — | needs bounded differential requests |
| WEB-B IDOR / BOLA / BFLA | PARTIAL | SecuriON (two-identity compare) | `web scan --identities FILE` sends the operator's URLs with two authorised identities and reports a shared object or a privileged path both reach. No identifier guessing; credentials and bodies never recorded |
| WEB-B role / tenant boundaries, privilege escalation rules | PLANNED | manual-assisted | Needs a workflow definition a human supplies |
| WEB-C injection at runtime | PLANNED | ZAP active | Deliberately not enabled: active scanning sends payloads |
| WEB-C injection in source | IMPLEMENTED_AND_TESTED | Semgrep rules | SQL, command, deserialization, path traversal |
| WEB-D XSS (reflected/stored/DOM) | PARTIAL | SecuriON (passive) + Semgrep | runtime confirmation is NOT_IMPLEMENTED (needs payloads); static indicators and inline-handler detection are implemented |
| WEB-D inline handlers against the CSP | IMPLEMENTED_AND_TESTED | SecuriON (passive) | silent when `script-src` excludes `unsafe-inline` |
| WEB-D sniffable JSON | IMPLEMENTED_AND_TESTED | SecuriON (passive) | silent when `nosniff` is set |
| WEB-E SSRF, LFI/RFI, XXE, file upload | PLANNED | — | Only the static path-traversal indicator exists |
| WEB-E debug / info disclosure | PARTIAL | SecuriON + rules | `debug-enabled` rule; server banner and missing headers observed passively |
| WEB-F API security | NOT_IMPLEMENTED | — | `api scan` exits 3 |
| WEB-G TLS / HSTS / CSP / headers / CORS | IMPLEMENTED_AND_TESTED | SecuriON (passive) | TLS inspection (`net/tls.py`), HSTS, CSP, `nosniff`, clickjacking, Referrer-Policy, CORS — 22 checks run per response |
| WEB-G mixed content | IMPLEMENTED_AND_TESTED | SecuriON (passive) | HTTPS page referencing `http://` sub-resources |
| WEB-G directory listing | IMPLEMENTED_AND_TESTED | SecuriON (passive) | matches a generated index, not the word "index" |
| WEB-G exposed config or key file | IMPLEMENTED_AND_TESTED | SecuriON (passive) | `.env`, `.git/config`, keys, backups — 200 with a body |
| WEB-G vulnerable components | IMPLEMENTED_AND_TESTED | pip-audit (consent-gated) | Python ecosystems only; OSV-Scanner multi-ecosystem coverage is not present |
| WEB-H business logic | PLANNED | manual-assisted | Out of scope for any scanner; must stay NOT_RUN without scenarios |

## 2. Android coverage (MOB-A … MOB-I)

| Check | Status | Engine | Notes |
| --- | --- | --- | --- |
| MOB-A manifest structure, permissions, exported components, debuggable/backup | IMPLEMENTED_AND_TESTED | built-in binary-XML parser | Verified against an `aapt2`-built APK with 8 findings |
| MOB-A network security config / cleartext | IMPLEMENTED_AND_TESTED | built-in | `android/network_config.py` reads the file the manifest names: base-config cleartext, per-domain exceptions, user-CA-only trust, debug-overrides; a missing or unparseable config is reported |
| MOB-A embedded secrets / hardcoded credentials | IMPLEMENTED_AND_TESTED | built-in secrets scanner | scrapes APK text entries |
| MOB-A vulnerable libraries | NOT_IMPLEMENTED | — | needs a DEX/native inventory |
| MOB-B Java/Kotlin source rules | IMPLEMENTED_AND_TESTED | Semgrep + 15-rule pack | verified from a pip install, 13 findings on the fixture |
| MOB-B exact file, line and column | IMPLEMENTED_AND_TESTED | Semgrep parser | line numbers match the source; never fabricated |
| MOB-C local storage | PARTIAL | static rules | `shared-preferences-secret` and `external-storage` rules; runtime storage behaviour NOT_RUN |
| MOB-D network communication | PARTIAL | static rules | `tls-validation-disabled` rule; no traffic interception |
| MOB-E authentication/session | PLANNED | — | requires runtime plus test accounts |
| MOB-F IPC / exported components / intents | IMPLEMENTED_AND_TESTED | manifest parser + rules | exported components; unverified deep links (no `autoVerify`); custom-scheme links; `grantUriPermissions` pass-on; `implicit-intent-secret` and `intent-redirect` rules |
| MOB-G runtime / dynamic behaviour | NOT_IMPLEMENTED | ADB | `mobile runtime` exits 3; user deferred it |
| MOB-H mobile backend/API | NOT_IMPLEMENTED | — | requires separate authorization of the API host |
| MOB-I dependencies / third-party SDKs | PARTIAL | built-in | `android/gradle.py` reads every Gradle file and version catalog: dynamic versions, snapshots, cleartext and shut-down repositories. No CVE matching — that needs an advisory lookup and consent; the inventory is its input. No DEX/native library inventory |

## 3. Finding provenance (V2 §5)

| Item | Status |
| --- | --- |
| Engine name, rule id, engine version, source adapter | IMPLEMENTED_AND_TESTED |
| Relative path with line/column range | IMPLEMENTED_AND_TESTED |
| Engine's original severity preserved | IMPLEMENTED_AND_TESTED (`engine_severity` in `Provenance`) |
| `source_method` (SAST/DAST/SCA) | IMPLEMENTED_AND_TESTED (`FindingMethod`) |
| Per-finding raw artifact reference | IMPLEMENTED_AND_TESTED (`source_artifact`) |
| `scan_profile`, `observed_at` per finding | IMPLEMENTED_AND_TESTED |
| Multiple provenance records per finding | IMPLEMENTED_AND_TESTED (a list; nothing is merged away) |
| Engine's original confidence preserved | IMPLEMENTED_AND_TESTED (`engine_confidence`) |
| Cross-engine correlation of the same issue | NOT_IMPLEMENTED (records are kept side by side; nothing groups them) |
| V2 validation vocabulary | PARTIAL (different words, same idea) |

## 4. Coverage accounting (V2 §7)

| Item | Status |
| --- | --- |
| Six-value status vocabulary | IMPLEMENTED_AND_TESTED |
| Execution counts in terminal and JSON | IMPLEMENTED_AND_TESTED |
| Per-check coverage table in reports | IMPLEMENTED_AND_TESTED (JSON and HTML, from one document) |
| Derived scan status never overclaims | IMPLEMENTED_AND_TESTED |

## 5. Engine Manager (V2.1)

| Command | Status |
| --- | --- |
| `securion doctor` | IMPLEMENTED_AND_TESTED |
| `securion engines list` / `info` | IMPLEMENTED_AND_TESTED |
| `securion setup --check` | IMPLEMENTED_AND_TESTED |
| `securion setup <engine>` | PARTIAL — pip engines only (`semgrep`); release-binary engines are refused with their official source |
| `securion setup --all` | PARTIAL — same restriction |
| `securion update` | PARTIAL — updates `securion-cli` only; there is no engine-update option (V2.1 §3) |
| Detect-before-install lifecycle | IMPLEMENTED_AND_TESTED (§4 steps 1–4, 9–12) |
| Consent and `--dry-run` | IMPLEMENTED_AND_TESTED |
| Checksum/signature verification | UNSUPPORTED — no downloader exists, so there is nothing to verify yet |
| Setup registry | IMPLEMENTED_AND_TESTED (advisory; revalidated on every detect) |

## 6. Distribution (V2.1 §2)

| Item | Status |
| --- | --- |
| Valid package metadata and console entry point | IMPLEMENTED_AND_TESTED |
| Wheel contains everything it needs | IMPLEMENTED_AND_TESTED (was broken; §2 of the audit) |
| `pip install git+https://…` | BLOCKED — needs a public repository URL |
| README git-install, upgrade, uninstall | IMPLEMENTED_AND_TESTED |
| README OS/Python support matrix | IMPLEMENTED_AND_TESTED (table; Linux is CI-configured, not verified here) |
| `python -m securion` | PLANNED |

## 7. Suggested order of work

1. **Provenance** (V2 §5) — small, model-only, unlocks the coverage table.
2. **Coverage table** (V2 §7) — a renderer over data the scan already persists.
3. **Distribution docs** (V2.1 §2) — README, `__main__.py`; no new behaviour.
4. **Engine Manager** (V2.1 §3–§9) — the largest piece and the one with the most safety
   surface. Build detection and `engines list` first, installers last, each behind
   consent and `--dry-run`.

Items 1 and 2 can be done without touching the security boundary. Item 4 downloads and
executes third-party binaries, so it needs the detection-only milestone to land and be
reviewed before any installer exists.