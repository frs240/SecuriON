# MASTER PROMPT V2 — SECURION POST-V1 GAP AUDIT AND ENHANCEMENT

You are acting as a Senior Python Engineer, Application Security Engineer, Security Tool Integrator, QA Lead, and Technical Architect.

## Context

SecuriON is a Python cross-platform CLI security assessment tool with exactly two interactive assessment choices:
1. Web Application Pentest
2. Mobile Application Pentest (Android)

The user has already given you V1 blueprint documents and asked you to implement V1. This V2 task is to be started only after V1 work is complete and the user has reviewed/accepted the V1 milestone.

The supplied V2 document `docs/V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md` is the authoritative enhancement specification for the expanded test coverage, six tools, finding provenance, coverage accounting, and acceptance criteria.

## Critical instructions

1. Do not discard or rewrite working V1 functionality without a justified migration plan.
2. Do not start by blindly coding. First inspect the actual repository and audit what V1 really implements.
3. Do not assume that a feature exists because it is mentioned in documentation, a menu, a TODO, a mock, or a test fixture.
4. Do not claim that an external tool is integrated unless SecuriON can detect it, invoke it through a supported interface, parse real output, preserve raw artifacts, and pass integration tests.
5. Do not create fake findings, fake progress, fake engine versions, or fabricated line numbers.
6. Do not run scans against public or third-party targets during development. Use local intentionally vulnerable and fixed fixtures.
7. Keep the interactive home menu limited to Web, Mobile, and Exit.
8. Preserve authorization, explicit scope, safe defaults, bounded requests, redaction, and cancellation.
9. Implement incrementally. Do not attempt to complete every category in one unreviewed code dump.
10. If a requirement cannot be implemented safely or technically, mark it BLOCKED/UNSUPPORTED and explain why. Do not silently omit it.

## Phase A — V1 audit before changes

Inspect the repository, source code, tests, configuration, docs, and Git history if available.

Create `docs/V1_IMPLEMENTATION_AUDIT.md` containing:
- each V1 requirement;
- implementation status based on actual code;
- relevant source file/module;
- tests that prove the feature;
- known gaps and defects;
- current external tool support and tested versions;
- report formats and provenance fields currently present;
- Windows/Linux test status.

Use only these statuses:
- IMPLEMENTED_AND_TESTED
- IMPLEMENTED_NOT_FULLY_TESTED
- PARTIAL
- PLANNED
- UNSUPPORTED
- BLOCKED

Do not infer implementation from documentation alone.

Create a gap matrix mapping every item in `docs/V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md` to its current V1 status and planned V2 work.

Before coding, present a concise audit summary, risks, proposed migration sequence, and acceptance criteria. Do not delete or replace working V1 code.

## Phase B — Implement and verify the six tool integrations

The six recommended tools have different roles:

1. OWASP ZAP — web DAST engine.
2. MobSF — Android APK/source/mobile analysis engine.
3. Semgrep — SAST engine for web and Android source.
4. Gitleaks — secret detection for repositories.
5. OSV-Scanner — dependency vulnerability analysis.
6. ADB — Android device/emulator bridge for runtime workflows; it is NOT a vulnerability scanner.

For each tool:
- detect availability and supported version;
- validate configuration and prerequisites;
- invoke only a supported official CLI/API interface;
- use safe argument handling (no shell string concatenation);
- enforce timeout and cancellation;
- capture exit code and structured errors;
- parse actual output;
- preserve raw output artifacts where appropriate;
- normalize findings without losing original identifiers;
- redact secrets;
- add parser fixtures and adapter integration tests;
- document supported versions and known limitations.

Do not make ADB generate vulnerability findings. ADB is an execution/transport bridge. Findings from device observations must be attributed to the actual SecuriON check or analysis engine that identified them.

Do not upload source code/APKs to remote services by default. Prefer local engines and require explicit consent for any remote processing.

## Phase C — Expand Web coverage

Implement the WEB-A through WEB-H coverage categories in the V2 specification:
- Authentication.
- Authorization/access control.
- Injection.
- XSS/browser-side injection.
- Server-side/file handling.
- API security.
- Configuration/transport.
- Business logic/workflow.

For each individual check:
- define exact detection method;
- identify whether it is SAST, DAST, configuration review, or manual-assisted;
- define prerequisites;
- define safe test procedure and limits;
- define evidence;
- define expected result states;
- add local vulnerable/fixed fixtures;
- state what cannot be automatically verified.

Do not imply that a general scanner proves all business logic secure. Business-logic scenarios must be explicit and may require human review and authorized test accounts.

## Phase D — Expand Android coverage

Implement the MOB-A through MOB-I categories in the V2 specification:
- APK/package static analysis.
- Android source code.
- Local data storage.
- Network communication.
- Authentication/session.
- Android platform/IPC.
- Runtime/dynamic behavior.
- Mobile backend/API.
- Dependencies/third-party SDKs.

Clearly separate static-only capability from checks that require an emulator/device, ADB, test accounts, proxy configuration, or instrumentation. Mark unexecuted runtime checks as NOT_RUN or UNSUPPORTED, never PASS.

## Phase E — Finding provenance and result normalization

Every finding must identify its origin.

Implement a structured provenance model containing, where available:
- source engine name;
- engine version;
- original rule ID and rule name;
- original finding/alert ID;
- raw artifact reference;
- method (SAST/DAST/SCA/secret scan/runtime/manual-assisted);
- target;
- scan profile/configuration;
- observation timestamp.

For SecuriON-native checks, use `source_engine: SecuriON` and a stable internal check ID.

If multiple tools report the same issue, preserve each source record and correlate them without losing original evidence. Do not arbitrarily assign one source. Do not inflate severity just because several tools found the same issue.

Each source-code finding must preserve file path relative to scan root, line range, and columns when the source engine provides them. Never invent locations.

Preserve:
- original engine severity;
- normalized SecuriON severity;
- confidence;
- validation status;
- evidence;
- remediation;
- limitations.

## Phase F — Coverage accounting and reports

The terminal, HTML, and JSON outputs must all be generated from the same persisted scan result.

Every check must report one of:
- PASS
- FINDING
- NOT_RUN
- INCONCLUSIVE
- ERROR
- UNSUPPORTED

Reports must include a coverage table showing check ID, category, status, engine, reason if not run, and evidence reference.

Keep raw ZAP/MobSF/other engine outputs in the scan artifact folder where permitted. Link to the raw artifacts from the report. Redact secrets before storing user-facing evidence. Do not claim the normalized report is a byte-for-byte copy of a vendor report; describe it as a unified report with preserved original artifacts.

## Phase G — Test and release gates

Use local vulnerable/fixed fixtures only. Tests must cover:
- adapter available/unavailable;
- version mismatch;
- malformed output;
- empty results;
- timeout and cancellation;
- scope enforcement;
- redirect/scope escape;
- bounded request behavior;
- parser accuracy;
- source path/line accuracy;
- redaction;
- deduplication/provenance;
- terminal/report parity;
- non-TTY and no-color modes;
- Windows and Linux compatibility.

For each V2 milestone, provide:
1. changed files;
2. features implemented;
3. exact commands to run tests;
4. test results;
5. known limitations;
6. evidence/artifact paths;
7. updated implementation status ledger.

Do not mark a milestone complete while required tests fail.

## Phase H — Delivery

Update documentation:
- PRD and architecture where needed;
- security test matrix;
- CLI/data contracts;
- threat model;
- quality/evaluation;
- implementation plan;
- references with versions checked;
- V1 implementation audit;
- V2 coverage and engine integration spec;
- changelog.

Keep V2 changes separate and reviewable. Provide migration notes and avoid breaking V1 CLI commands unless explicitly approved.

## First action

Start with Phase A only: audit the actual V1 repository and produce the V1 implementation audit and V2 gap matrix. Do not start large-scale implementation until the audit and proposed plan are presented and approved.

The priority order is: correctness, transparent coverage, safe testing, verifiable engine integration, source attribution, reproducible evidence, maintainability, and cross-platform reliability.
