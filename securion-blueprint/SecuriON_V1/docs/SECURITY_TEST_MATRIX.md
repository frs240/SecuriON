# Security Testing Matrix

This document defines what SecuriON should test, where the weakness lives, and which method is appropriate. It is a planned coverage matrix, not a claim that these tests are implemented.

## 1. Important distinction: client, API, and backend

A mobile app is often a client of a backend. A login request from Android may be vulnerable to SQL injection because the server constructs an unsafe SQL query. The finding belongs to the backend/API asset. A mobile assessment can identify API endpoints and test them only when the API is explicitly included in the authorized scope.

Android can also use local SQLite/Room databases. Unsafe query construction can cause local SQL injection or data access issues, but that is distinct from server-side SQL injection.

A web/mobile client does not reveal every backend route or business rule. API testing and source-code review are separate assessment surfaces.

## 2. Method labels

- **SAST:** static source-code analysis.
- **DAST:** tests against a running application/API.
- **SCA:** dependency and known-vulnerability analysis.
- **Secrets:** credential/key/token discovery.
- **Config:** manifest, server, build, deployment, or security configuration checks.
- **Runtime:** instrumentation/observation while the app runs.
- **Manual-assisted:** requires test accounts, workflow knowledge, or human confirmation.

## 3. Web and API matrix

| Area | Checks | Method | Notes |
|---|---|---|---|
| Injection | SQL, NoSQL, OS command, LDAP/template injection where applicable | SAST + bounded DAST | Do not run destructive payloads; server-side validation required |
| XSS | Reflected, stored, DOM-based indicators; output encoding | SAST + DAST | DOM XSS needs browser-aware analysis; avoid harmful payloads |
| Authentication | Weak configuration, session lifecycle, MFA enforcement indicators, password reset flow | SAST + DAST + manual-assisted | No brute force or credential stuffing |
| Authorization | IDOR/BOLA, horizontal/vertical privilege checks, function-level access | DAST + manual-assisted + SAST | Requires at least two controlled test roles and known object ownership |
| Session management | Cookie flags, session rotation, logout invalidation, fixation indicators | DAST + SAST | Validate behavior, not just cookie presence |
| CSRF | Token/origin protections on state-changing browser requests | DAST + SAST | Consider SameSite and API architecture |
| CORS | Overly broad origins, credentialed cross-origin policy | DAST + config | Do not equate wildcard alone with exploitability |
| HTTP security | HSTS, CSP, frame protections, content-type options, referrer policy | Passive DAST/config | Context-dependent recommendations |
| TLS | Protocol/cipher/certificate configuration, hostname validation | Config/DAST | Test from controlled host; do not disable validation globally |
| API security | BOLA, broken auth, property-level auth, mass assignment, rate/resource limits, SSRF indicators, unsafe consumption | DAST + SAST + manual-assisted | Map to current OWASP API Security project |
| File handling | Upload validation, path traversal, unsafe download, MIME confusion | SAST + bounded DAST | No destructive file writes |
| SSRF | URL fetch features, allowlist validation, redirect/DNS controls | SAST + safe DAST | Never probe cloud metadata or third-party internal services |
| Business logic | Price/quantity manipulation, workflow bypass, replay, duplicate actions, state transitions | Manual-assisted + targeted tests | Requires domain-specific scenarios |
| Error handling | Stack traces, verbose errors, sensitive data in responses | DAST + SAST | Redact evidence |
| Cache | Sensitive response caching, cache-control, cache key concerns | DAST + config | Context-dependent |
| WebSockets | Origin/auth checks, message authorization, sensitive data | DAST + manual-assisted | Optional later capability |
| GraphQL | Introspection exposure, authorization, depth/cost controls, resolver injection | DAST + SAST | Only when detected/in scope |
| Deserialization | Unsafe object binding/deserialization | SAST + dependency review | Avoid exploit payload execution |
| Dependency/config | Vulnerable packages, debug mode, default config, exposed files | SCA + config | Database freshness recorded |

## 4. Android application matrix

| Area | Checks | Method | Notes |
|---|---|---|---|
| Platform configuration | min/target SDK, exported components, debuggable, backup, cleartext traffic | APK config + source | Interpret with Android version and app role |
| Permissions/privacy | Excessive or unexplained permissions, sensitive data access | Manifest + source + runtime | Flag for review; permission presence alone is not a vulnerability |
| Local storage | Preferences, files, SQLite/Room, cache, logs, clipboard, screenshots | SAST + runtime | Check whether sensitive data is stored and protected |
| Local SQL | Unsafe SQLite query construction, rawQuery concatenation, ORM misuse | SAST + targeted tests | Local DB issue; not the same as backend SQLi |
| Authentication | Token lifecycle, logout, biometric integration assumptions, client-only auth checks | SAST + runtime + API tests | Real authorization must be server-enforced |
| API communication | Cleartext traffic, endpoint discovery, auth headers, certificate validation, sensitive logging | SAST + runtime + API DAST | API backend requires explicit scope |
| Cryptography | Hardcoded keys, weak algorithms, insecure random, custom crypto | SAST + config | Do not report algorithm names without context |
| WebView | JavaScript bridge exposure, unsafe URL loading, file access, mixed content | SAST + runtime | Test only relevant WebView flows |
| Deep links/intents | Unvalidated deep links, intent spoofing, exported components, pending intents | Static + runtime | Requires Android component context |
| IPC/components | Activity/service/receiver/provider exposure and permission checks | Manifest + source + runtime | Verify externally reachable behavior |
| Secrets | API keys, private keys, credentials, tokens in APK/resources/assets | Secrets + decompilation | Distinguish public client identifiers from secrets |
| Build/release | Debug flags, signing/config leakage, backup/debug artifacts | Build/APK config | Signing certificate presence alone is not a flaw |
| Dependencies | Vulnerable Android/Gradle libraries and SDKs | SCA | Use lock/manifest data and advisory freshness |
| Code quality | Unsafe reflection, dynamic code loading, WebView misuse, insecure file APIs | SAST | Rule findings need context |
| Runtime resilience | Root/debug/tamper detection observations | Runtime/manual | Resilience is not a substitute for server-side controls |
| Privacy | Sensitive data in logs, analytics, clipboard, backup, screenshots | SAST + runtime | Minimize collection and redact evidence |
| Backend/API | SQL/NoSQL injection, BOLA, auth bypass, rate limits, business logic | API DAST + backend SAST | Test only if backend is in scope |

## 5. Codebase security analysis (web and Android)

Codebase testing is a first-class module, not an optional afterthought. It should accept a repository/source directory and identify languages/frameworks before selecting rules.

### 5.1 SAST categories
- Injection sources and sinks (SQL, command, template, LDAP, path).
- Unsafe deserialization and dynamic evaluation.
- Broken access-control patterns and missing authorization checks where statically inferable.
- Hardcoded credentials and cryptographic secrets.
- Weak cryptographic APIs and insecure random.
- Path traversal and unsafe file operations.
- SSRF-prone URL-fetch patterns.
- XSS and output encoding issues.
- Unsafe redirects and URL validation.
- Insecure TLS/certificate-validation overrides.
- Sensitive data in logs and exception messages.
- Insecure temporary-file handling.
- Race conditions and concurrency hazards where supported by language-specific analyzers.
- Android WebView, exported component, intent, storage, and SQLite query patterns.

### 5.2 Business-logic and control-flow analysis
Generic SAST cannot reliably understand every business rule. SecuriON should provide a workflow-assisted layer:
- Identify routes/controllers, service methods, authorization middleware, data access layer, and state-changing endpoints.
- Build a route-to-handler inventory when framework/language support exists.
- Highlight endpoints where authorization annotations/middleware appear absent or inconsistent; label as review candidates unless proven.
- Support user-authored workflow scenarios: actor/role, initial state, action, expected state, forbidden state, and evidence.
- Provide test templates for ownership checks, role boundaries, replay/idempotency, multi-step workflow ordering, and price/quantity constraints.
- Do not invent expected business rules. The project owner/tester must define them.
- Dynamic workflow tests use dedicated test accounts and synthetic data.

### 5.3 Dependency and supply-chain checks
- Parse supported package manifests and lockfiles.
- Match dependency versions against a vulnerability advisory source.
- Record advisory database timestamp/source.
- Identify outdated or risky dependencies, license metadata, and dependency confusion indicators only where evidence supports them.
- Do not automatically upgrade dependencies.
- Treat transitive dependency paths explicitly.

### 5.4 Secret scanning
- Detect likely tokens, passwords, private keys, and cloud credentials.
- Redact the secret value in terminal/report output.
- Provide file path and line range where safe.
- Never transmit discovered secrets to an external validation service by default.
- Avoid validating credentials by attempting login.

### 5.5 Configuration and infrastructure
Later capability: Dockerfile, Compose, Kubernetes, CI workflows, reverse proxy, environment/config files, security headers, debug settings, file permissions, and exposed secrets. Avoid treating every development-only setting as production vulnerability without context.

## 6. Shared test areas and where they belong

| Test | Web | Android | Backend/API |
|---|---:|---:|---:|
| SQL injection | Yes | Local SQLite only | Yes |
| NoSQL injection | If used | If local NoSQL used | Yes |
| XSS | Yes | WebView context only | API output/context |
| Authentication | Yes | Client behavior | Yes |
| Authorization/IDOR | Yes | Client + API workflow | Yes |
| Hardcoded secrets | Source | APK/source | Backend source/config |
| Dependency vulnerabilities | Yes | Yes | Yes |
| TLS/certificate validation | Browser/server config | App network stack | API/server |
| Business logic | Yes | Client workflow | Usually server-enforced |
| Insecure storage | Server-side storage | Device storage | Server storage |
| File upload/download | Yes | App/API flow | Backend handler |

## 7. Finding state and severity

Execution state:
- `PASS`: test executed and no issue detected within its defined scope.
- `FINDING`: test produced a candidate or confirmed issue; validation state is separate.
- `NOT_RUN`: not executed.
- `INCONCLUSIVE`: executed but evidence was insufficient.
- `ERROR`: test failed.
- `UNSUPPORTED`: capability not available for this target.

Validation status:
- `CONFIRMED`: evidence meets the rule's defined verification criteria.
- `POTENTIAL`: plausible signal, not verified.
- `NEEDS_REVIEW`: requires human/business context.
- `REJECTED`: reviewed and determined not to be a vulnerability.

Severity: Informational, Low, Medium, High, Critical. Use CVSS only when enough information exists and record the CVSS version/vector. Do not mechanically assign Critical to a rule match.

Confidence: Low, Medium, High, based on evidence strength and validation method.

## 8. Coverage limitations

A scan only covers the assets, code paths, accounts, roles, devices, app versions, and test cases actually exercised. Dynamic tests may miss hidden routes or states. Static tools may miss runtime-generated behavior and produce false positives. Reports must list exclusions, skipped checks, unsupported languages, and test environment.
