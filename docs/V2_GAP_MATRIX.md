# V2 gap matrix

Every item in `V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md` and
`V2_GITHUB_DISTRIBUTION_AND_ENGINE_MANAGER.md`, mapped to what the code actually does.
Statuses are the V2 vocabulary: `IMPLEMENTED_AND_TESTED`, `IMPLEMENTED_NOT_FULLY_TESTED`,
`PARTIAL`, `PLANNED`, `UNSUPPORTED`, `BLOCKED`.

Evidence for every "implemented" line is a source file plus a test file, listed in
`docs/V1_IMPLEMENTATION_AUDIT.md`. A category is not a capability: the statuses below are
per check, and a category heading is only as complete as its weakest unimplemented line.

## 1. Web coverage (WEB-A … WEB-H)

| Check | Status | Engine / method | Notes |
| --- | --- | --- | --- |
| WEB-A authentication flow | PLANNED | manual-assisted | No test accounts, no auth workflow modelling |
| WEB-A session cookie flags | IMPLEMENTED_AND_TESTED | SecuriON (passive) | `net/checks.py` reads `Secure`/`HttpOnly`/`SameSite` off a response |
| WEB-A account enumeration | PLANNED | — | needs bounded differential requests |
| WEB-B IDOR / BOLA / BFLA | PLANNED | manual-assisted | Requires two authorized identities; not modelled |
| WEB-C injection at runtime | PLANNED | ZAP active | Deliberately not enabled: active scanning sends payloads |
| WEB-C injection in source | IMPLEMENTED_AND_TESTED | Semgrep rules | SQL, command, deserialization, path traversal |
| WEB-D XSS (reflected/stored/DOM) | PLANNED | manual/ZAP active | Static indicator rule exists (`securion.python.xss.raw-html-response`); no runtime confirmation |
| WEB-E SSRF, LFI/RFI, XXE, file upload | PLANNED | — | Only the static path-traversal indicator exists |
| WEB-E debug / info disclosure | PARTIAL | SecuriON + rules | `debug-enabled` rule; server banner and missing headers observed passively |
| WEB-F API security | NOT_IMPLEMENTED | — | `api scan` exits 3 |
| WEB-G TLS / HSTS / CSP / headers / CORS | PARTIAL | SecuriON (passive) | TLS inspection (`net/tls.py`) and several header checks are implemented and tested; CORS and HSTS are not |
| WEB-G vulnerable components | IMPLEMENTED_AND_TESTED | pip-audit (consent-gated) | Python ecosystems only; OSV-Scanner multi-ecosystem coverage is not present |
| WEB-H business logic | PLANNED | manual-assisted | Out of scope for any scanner; must stay NOT_RUN without scenarios |

## 2. Android coverage (MOB-A … MOB-I)

| Check | Status | Engine | Notes |
| --- | --- | --- | --- |
| MOB-A manifest structure, permissions, exported components, debuggable/backup | IMPLEMENTED_AND_TESTED | built-in binary-XML parser | Verified against an `aapt2`-built APK with 8 findings |
| MOB-A network security config / cleartext | PARTIAL | built-in | manifest-level flags read; the `network_security_config.xml` file itself is not parsed |
| MOB-A embedded secrets / hardcoded credentials | IMPLEMENTED_AND_TESTED | built-in secrets scanner | scrapes APK text entries |
| MOB-A vulnerable libraries | NOT_IMPLEMENTED | — | needs a DEX/native inventory |
| MOB-B Java/Kotlin source rules | IMPLEMENTED_AND_TESTED | Semgrep + 15-rule pack | verified from a pip install, 13 findings on the fixture |
| MOB-B exact file, line and column | IMPLEMENTED_AND_TESTED | Semgrep parser | line numbers match the source; never fabricated |
| MOB-C local storage | PARTIAL | static rules | `shared-preferences-secret` and `external-storage` rules; runtime storage behaviour NOT_RUN |
| MOB-D network communication | PARTIAL | static rules | `tls-validation-disabled` rule; no traffic interception |
| MOB-E authentication/session | PLANNED | — | requires runtime plus test accounts |
| MOB-F IPC / exported components / intents | PARTIAL | manifest parser + rules | exported components from the manifest; `implicit-intent-secret`, `intent-redirect` rules |
| MOB-G runtime / dynamic behaviour | NOT_IMPLEMENTED | ADB | `mobile runtime` exits 3; user deferred it |
| MOB-H mobile backend/API | NOT_IMPLEMENTED | — | requires separate authorization of the API host |
| MOB-I dependencies / third-party SDKs | NOT_IMPLEMENTED | — | no DEX/library inventory |

## 3. Finding provenance (V2 §5)

| Item | Status |
| --- | --- |
| Engine name, rule id, engine version, source adapter | IMPLEMENTED_AND_TESTED |
| Relative path with line/column range | IMPLEMENTED_AND_TESTED |
| Engine's original severity preserved | NOT_IMPLEMENTED |
| `source_method` (SAST/DAST/SCA) | NOT_IMPLEMENTED |
| Per-finding raw artifact reference | NOT_IMPLEMENTED |
| `scan_profile`, `observed_at` per finding | PARTIAL (on the scan, not the finding) |
| Multiple provenance records / correlation | NOT_IMPLEMENTED |
| V2 validation vocabulary | PARTIAL (different words, same idea) |

## 4. Coverage accounting (V2 §7)

| Item | Status |
| --- | --- |
| Six-value status vocabulary | IMPLEMENTED_AND_TESTED |
| Execution counts in terminal and JSON | IMPLEMENTED_AND_TESTED |
| Per-check coverage table in reports | NOT_IMPLEMENTED |
| Derived scan status never overclaims | IMPLEMENTED_AND_TESTED |

## 5. Engine Manager (V2.1)

| Command | Status |
| --- | --- |
| `securion doctor` | IMPLEMENTED_AND_TESTED |
| `securion setup` / `--all` / `--check` / `<engine>` | PLANNED |
| `securion update` | PLANNED |
| `securion engines list` / `info` | PLANNED |
| Detect-before-install lifecycle | PLANNED |
| Consent, `--dry-run`, checksum verification | PLANNED |
| Setup registry | PLANNED |

## 6. Distribution (V2.1 §2)

| Item | Status |
| --- | --- |
| Valid package metadata and console entry point | IMPLEMENTED_AND_TESTED |
| Wheel contains everything it needs | IMPLEMENTED_AND_TESTED (was broken; §2 of the audit) |
| `pip install git+https://…` | BLOCKED — needs a public repository URL |
| README git-install, upgrade, uninstall | PLANNED |
| README OS/Python support matrix | PARTIAL |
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