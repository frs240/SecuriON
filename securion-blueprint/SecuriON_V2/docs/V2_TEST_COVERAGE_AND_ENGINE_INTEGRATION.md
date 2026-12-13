# SecuriON V2 — Complete Security Test Coverage & Engine Integration Specification

**Status:** V2 enhancement specification to be applied only after V1 is completed and audited.  
**Purpose:** Turn the previously discussed Web and Android test categories into explicit, traceable implementation requirements.  
**Important:** A category in this matrix is a target capability, not proof that the current code implements it. Each item must have an implementation status and test evidence.

## 1. V2 scope and principles

SecuriON retains two interactive assessment choices:
1. Web Application Pentest
2. Mobile Application Pentest (Android)

Source-code, API, dependency, secrets, and runtime checks are sub-workflows within the relevant Web or Mobile assessment. Do not add additional top-level assessment choices.

Every check must declare:
- check ID and category;
- applicable target type (web, API, Android APK, Android source, Android runtime);
- method (SAST, DAST, SCA, secret scan, configuration review, runtime-assisted, manual-assisted);
- required engine(s) and minimum supported version, if applicable;
- prerequisites and permissions;
- whether it is passive, active, or potentially state-changing;
- safe execution limits;
- evidence expected;
- result states supported;
- limitations and known blind spots;
- unit/integration/fixture tests.

Do not represent an unsupported, skipped, unavailable, or unexecuted check as PASS. Use `PASS`, `FINDING`, `NOT_RUN`, `INCONCLUSIVE`, `ERROR`, or `UNSUPPORTED`. Distinguish `severity`, `confidence`, and `validation_status`.

## 2. Web Application coverage

### WEB-A — Authentication
- Login and authentication flow weaknesses.
- Password policy and weak password handling indicators.
- Session lifecycle, expiration, invalidation, and logout behavior.
- Session fixation indicators.
- MFA enforcement and recovery workflow review.
- Password reset and account recovery workflow.
- Account enumeration indicators.
- Authentication bypass indicators.
- Cookie/session token flags and handling.

Automation limits: a scanner may identify observable configuration and behavior, but cannot prove all account recovery or MFA business rules without authorized test accounts and explicit workflow scenarios.

### WEB-B — Authorization and access control
- IDOR indicators.
- BOLA (Broken Object Level Authorization).
- BFLA (Broken Function Level Authorization).
- Horizontal privilege escalation.
- Vertical privilege escalation.
- Role/tenant boundary enforcement.
- Access-control checks on direct object and function requests.
- Server-side authorization enforcement.

Requirements: require at least two appropriately authorized test identities/roles for comparative checks. Never access unrelated real-user data. Use seeded test objects and bounded requests.

### WEB-C — Injection
- SQL injection.
- NoSQL injection.
- OS command injection.
- LDAP injection.
- XPath injection.
- Server-side template injection.
- ORM/query construction injection indicators.
- HTTP header injection/response splitting indicators.

Use safe, non-destructive test cases and bounded profiles. Do not run destructive queries, shell commands, or data-modifying payloads. Distinguish static indicators from runtime-confirmed behavior.

### WEB-D — Cross-site scripting and browser-side injection
- Reflected XSS.
- Stored XSS, using controlled test content and accounts.
- DOM-based XSS indicators.
- HTML injection.
- Unsafe JavaScript sinks and source-to-sink flows.
- Output encoding/context handling.
- Client-side template injection indicators.

Never inject executable payloads into third-party users or production data. Use harmless proof markers and controlled test accounts.

### WEB-E — Server-side and file handling
- SSRF indicators, using allowlisted controlled callback targets only when explicitly authorized.
- Path traversal.
- Local/remote file inclusion indicators.
- File upload validation and storage controls.
- Unrestricted file access.
- XXE indicators.
- Unsafe deserialization indicators.
- Information disclosure and debug endpoints.
- Error handling and stack trace exposure.
- Request smuggling indicators only where safe, supported, and explicitly authorized.

Avoid accessing cloud metadata, internal networks, local files, or external systems outside the declared scope.

### WEB-F — API security
- API authentication and token handling.
- BOLA and object-level authorization.
- BFLA and function-level authorization.
- Excessive data exposure / property-level authorization.
- Mass assignment.
- Improper rate limiting (bounded, low-volume checks only).
- API key and secret exposure.
- JWT validation/configuration weaknesses.
- CORS misconfiguration.
- GraphQL introspection and authorization/configuration review.
- GraphQL depth/complexity controls (non-DoS bounded checks).
- WebSocket authentication, authorization, and message validation.
- API input/output schema validation.
- File upload endpoints.
- Versioning and deprecated endpoint exposure.

API testing is in scope only when the API host/routes are explicitly included in the authorization scope, even if discovered through a mobile or web client.

### WEB-G — Configuration, transport, and infrastructure-facing checks
- HTTPS/TLS configuration.
- HSTS.
- CSP.
- Security headers.
- CORS.
- Cookie Secure, HttpOnly, and SameSite attributes.
- Mixed content.
- Directory listing.
- Exposed debug/configuration files.
- Default credential indicators (no credential guessing).
- Server/banner information disclosure.
- Known vulnerable server-side components and dependencies.

Do not perform broad network discovery or infrastructure scanning unless separately authorized.

### WEB-H — Business logic and workflow
- Price/quantity manipulation in controlled test orders.
- Coupon/discount reuse and boundary conditions.
- Checkout and payment-state transition enforcement.
- Transaction replay indicators.
- Refund workflow authorization.
- Step/order bypass.
- Verification workflow bypass.
- Account/tenant quota enforcement.
- Race-condition indicators in controlled test records.
- State transition and idempotency checks.

This is manual-assisted and scenario-driven. Do not claim exhaustive business-logic coverage from ZAP, SAST, or generic crawling. Provide a workflow scenario builder/checklist, evidence capture, and explicit `NOT_RUN` when scenarios were not executed.

## 3. Android Mobile Application coverage

### MOB-A — APK/package static analysis
- APK metadata and package structure.
- AndroidManifest.xml analysis.
- Permission inventory and excessive permission indicators.
- Exported Activities, Services, Broadcast Receivers, and Content Providers.
- Debuggable and backup configuration.
- Network Security Configuration.
- Cleartext traffic configuration.
- Embedded API keys and secrets.
- Hardcoded credentials.
- Insecure configuration.
- Vulnerable library inventory.
- Signing and package integrity metadata where available.

### MOB-B — Android source-code analysis
- Java/Kotlin source scanning.
- Hardcoded secrets and credentials.
- Insecure cryptography and weak random generation.
- Insecure TLS/certificate validation.
- Insecure WebView settings and JavaScript interfaces.
- Unsafe Intent handling.
- Deep-link validation weaknesses.
- Exported component access-control weaknesses.
- Insecure deserialization.
- SQL/SQLite query construction and injection indicators.
- Insecure logging.
- Sensitive data exposure.
- File/path handling.
- Permission and IPC misuse.

Every source finding must retain relative file path, start/end line, columns when available, symbol/function when available, rule ID, and engine provenance. Never fabricate source locations.

### MOB-C — Local data storage
- SharedPreferences storage and protection.
- SQLite and Room database handling.
- Internal storage permissions and sensitive data.
- External/shared storage exposure.
- Cache and temporary file leakage.
- Backup/export configuration.
- Logs containing sensitive information.
- Clipboard exposure indicators.
- Screenshot/recents protection configuration.
- Local token/session storage.

Some checks require runtime/device access. Static-only runs must mark runtime-dependent checks `NOT_RUN` or `UNSUPPORTED`, not PASS.

### MOB-D — Network communication
- HTTP cleartext traffic.
- TLS configuration and trust handling.
- Hostname validation.
- Certificate validation behavior.
- Certificate pinning implementation review (not a blanket requirement).
- Sensitive data in requests/responses.
- Token exposure.
- Network Security Config weaknesses.
- Verbose network error leakage.

Dynamic interception requires an authorized test device, test accounts, and an explicitly configured proxy/certificate setup. Do not bypass protections on third-party applications without authorization.

### MOB-E — Authentication and session
- Login implementation indicators.
- Token storage and lifecycle.
- Access token expiration.
- Refresh token handling.
- Logout/session invalidation.
- Password reset and account recovery workflow.
- Biometric authentication implementation review.
- Authentication state enforcement.
- Backend authorization dependency.

### MOB-F — Android platform and IPC
- Exported component exposure.
- Intent spoofing and unsafe intent data.
- PendingIntent mutability/flags.
- Deep-link hijacking and validation.
- Content Provider permissions/path exposure.
- Broadcast Receiver exposure.
- Service exposure.
- Permission misuse.
- FileProvider configuration.
- WebView bridge exposure.
- Task/overlay-related configuration indicators where relevant.
- IPC trust boundaries.

### MOB-G — Runtime/dynamic behavior
- Runtime behavior and log observation.
- Sensitive data in logs, memory, or files where safely observable.
- Network traffic behavior.
- Storage behavior.
- Runtime permission behavior.
- WebView behavior.
- Crash/error leakage.
- Debuggable/runtime configuration.
- Root/debugger detection implementation review (informational; not automatically a vulnerability).
- Runtime instrumentation checks where authorized and technically supported.

Runtime support depends on OS, emulator/device, Android SDK/ADB, app compatibility, and sometimes root/instrumentation. State prerequisites clearly.

### MOB-H — Mobile backend/API
Reuse the Web API security checks for backend endpoints, but only after validating that API domains and routes are explicitly authorized and in scope. Do not assume that permission to test an APK automatically authorizes testing every backend service it contacts.

### MOB-I — Dependencies and third-party SDKs
- Known vulnerable Android libraries.
- Outdated dependencies.
- Known CVEs/advisories.
- Third-party SDK configuration.
- Dependency provenance and supply-chain indicators.
- License/inventory metadata where supported.

## 4. Six recommended tools: role and integration requirements

The six recommendations are not six equivalent scanners. ADB is a platform bridge/orchestration utility, not a vulnerability scanner.

| Tool | Role in SecuriON | Primary workflow | Required integration |
|---|---|---|---|
| OWASP ZAP | Web DAST engine | Web | API/CLI adapter, version check, scan control, alert parser, raw report retention |
| MobSF | Mobile analysis engine | Mobile | Local API/CLI adapter, APK/source upload to local instance, report parser, raw report retention |
| Semgrep | SAST engine | Web and Mobile source | CLI adapter, rule/config selection, JSON/SARIF parser, source locations |
| Gitleaks | Secret detection | Web and Mobile source | CLI adapter, JSON report parser, redaction, secret-safe evidence |
| OSV-Scanner | Dependency vulnerability analysis | Web and Mobile source | CLI adapter, JSON/SARIF parser, package/version/advisory provenance |
| Android Debug Bridge (ADB) | Android device/emulator bridge | Mobile runtime | Device discovery, package/device operations, log collection, explicit confirmation for state-changing actions |

### Integration principles

- Use supported official interfaces and document tested versions.
- Do not silently replace an unavailable engine with a mock.
- Detect binary/service availability and version before execution.
- Record executable/API method, version, configuration/profile, start/end time, exit status, and output artifact path.
- Keep raw engine output as an artifact where safe and legally permitted.
- Normalize results without discarding original rule IDs, severity, evidence, or locations.
- Parse engine errors separately from vulnerability findings.
- Pin/test supported versions and handle schema changes.
- Do not claim feature parity with the external tool.
- Make each adapter independently testable.
- ADB must never be reported as a scanner or vulnerability source; attribute findings to the analysis that identified them (e.g. MobSF, Semgrep, or a SecuriON runtime check).

## 5. Finding provenance: mandatory source attribution

Every finding must include a `provenance` object:

```json
{
  "source_engine": "OWASP ZAP",
  "source_engine_version": "recorded-at-runtime",
  "source_rule_id": "engine-rule-id",
  "source_rule_name": "engine-rule-name-if-available",
  "source_finding_id": "original-engine-alert-id-if-available",
  "source_artifact": "raw/zap/report.json",
  "source_method": "DAST",
  "source_target": "in-scope-target",
  "scan_profile": "passive",
  "observed_at": "ISO-8601 timestamp"
}
```

For SecuriON-native checks, use `source_engine: "SecuriON"` and a stable internal check ID. For aggregated findings from multiple engines, retain an array of provenance records; do not arbitrarily choose one source.

Each finding should also preserve:
- original engine severity and SecuriON normalized severity;
- original engine confidence if provided and normalized confidence;
- validation status (`unverified`, `reviewed`, `validated`, `false_positive`, `inconclusive`);
- evidence references and redacted snippets;
- relative file path and line/column range for code findings;
- target URL/endpoint/component for runtime findings;
- remediation and limitations.

Never expose API keys, authorization headers, passwords, tokens, or full sensitive request/response bodies in reports. Store only redacted evidence by default.

## 6. Duplicate handling and correlation

When multiple engines report the same underlying issue:
- preserve each original engine finding and provenance;
- create a correlated group or canonical finding;
- show which engines independently reported it;
- do not inflate the severity solely because multiple tools found it;
- retain separate evidence and source rule IDs;
- allow reviewers to inspect raw engine findings.

Deduplication must be conservative. Similar titles alone are insufficient to merge findings.

## 7. Coverage accounting

Each scan report must include a coverage table with:
- check ID;
- category;
- applicable target;
- status;
- engine;
- reason if not run;
- evidence reference if executed.

A category may contain checks with different statuses. Do not summarize a category as PASS if some relevant checks were not run.

Example:

| Check | Status | Engine | Reason |
|---|---|---|---|
| WEB-C-SQLI | NOT_RUN | ZAP | Active profile not authorized |
| WEB-G-HSTS | PASS | SecuriON | Header observed |
| WEB-H-COUPON-REUSE | NOT_RUN | Manual-assisted | No workflow scenario supplied |

## 8. Required test strategy

Use intentionally vulnerable and fixed local fixtures. Never use public targets as test fixtures.

For every adapter:
- missing executable/service;
- unsupported version;
- successful execution against local fixture;
- non-zero exit status;
- timeout;
- malformed/changed output schema;
- empty findings;
- findings with missing optional fields;
- raw artifact retention;
- redaction;
- cancellation;
- deterministic parser tests using sanitized fixture outputs.

For source analysis:
- verify exact file path and line ranges;
- test multi-line findings;
- test Windows and POSIX path normalization;
- test generated/vendor files exclusion;
- test secret redaction;
- test false-positive and confidence handling.

For reporting:
- verify source provenance appears in HTML and JSON;
- verify terminal/report parity;
- verify coverage statuses;
- verify raw artifacts are linked;
- verify secrets are not leaked.

For safe dynamic testing:
- use local lab applications and seeded test accounts;
- test scope enforcement, request budgets, timeouts, and stop behavior;
- verify redirects cannot escape scope;
- verify API hosts require explicit authorization.

## 9. V2 acceptance criteria

V2 is not complete merely because all categories appear in a menu or report template.

A capability is `IMPLEMENTED` only when:
1. Its check has executable implementation or a working external adapter.
2. It has defined prerequisites and safe behavior.
3. It produces structured result states.
4. Its findings preserve provenance and evidence.
5. It has automated tests using controlled fixtures.
6. Its limitations are documented.
7. It has been verified on the supported host platform(s).

Use a status ledger with:
- `IMPLEMENTED_AND_TESTED`
- `IMPLEMENTED_NOT_FULLY_TESTED`
- `PARTIAL`
- `PLANNED`
- `UNSUPPORTED`
- `BLOCKED`

Do not claim that SecuriON performs every listed test until the corresponding acceptance criteria are met.
