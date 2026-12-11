# Product Requirements Document (PRD)

**Product:** SecuriON  
**Working tagline:** Unified Web & Android Application Security Assessment CLI  
**Status:** Draft for Phase 1  
**Owner:** Project owner  
**Implementation:** AI coding agent, under owner review  
**Primary language:** Python  
**Initial host OS:** Windows and Linux  
**Initial target platforms:** Web, API, Android  
**Distribution target:** Python package and CLI entry point

## 1. Executive summary

SecuriON is a modular, command-line security assessment framework for authorized testing of web applications, APIs, Android applications, and their source code. It will coordinate established tools (for example, OWASP ZAP and MobSF) and SecuriON-owned checks. Its differentiating value is not simply wrapping scanners: it is consistent scope management, a normalized finding model, evidence handling, validation state, risk context, repeatable scans, and actionable reports.

SecuriON is an assessment aid, not a guarantee of security, a replacement for expert review, or an autonomous exploitation framework.

## 2. Problem statement

Developers and students often need several separate tools and manual workflows to assess:
- a running web application;
- API endpoints used by web and mobile clients;
- an Android APK or source repository;
- application code, dependencies, secrets, and configuration;
- authentication, authorization, and business workflows.

Results from different tools use different formats and severity labels. Duplicate findings, false positives, missing evidence, and unclear remediation make results difficult to compare or defend academically.

SecuriON aims to provide one consistent CLI workflow while preserving the distinct methods required for each target type.

## 3. Goals

1. Provide a cross-platform CLI for Windows and Linux.
2. Support web URL, API, source-code, Android APK, Android source, and authorized runtime/device assessment as separate target modes.
3. Integrate selected mature scanners through adapters.
4. Implement SecuriON-owned checks where they add value and are maintainable.
5. Include codebase security analysis: SAST, secrets, dependency/SCA, configuration checks, and targeted semantic/business-logic review assistance.
6. Normalize findings with evidence, severity, confidence, validation status, references, and remediation.
7. Support reproducible scan records and HTML/JSON/PDF reports.
8. Evaluate detection quality using controlled vulnerable and fixed test fixtures.
9. Be extensible through a documented plugin interface.
10. Be safe by default and require authorization for active tests.

## 4. Non-goals for initial release

- iOS testing.
- Cloud-hosted SaaS platform or centralized telemetry.
- Autonomous exploitation, persistence, lateral movement, credential theft, or data exfiltration.
- Brute-force, password spraying, denial-of-service, stress testing, or destructive tests.
- Claiming complete verification of business logic from static scanning alone.
- Replacing manual penetration testing, secure code review, or threat modeling.
- Automatically scanning every discovered host or third-party service.
- Uploading customer code or artifacts to external services without explicit opt-in.

## 5. Users and use cases

### Primary users
- Student/researcher testing owned lab projects.
- Developer assessing their own web/mobile application.
- Security tester with explicit written authorization.
- Maintainer running repeatable checks in local development or CI.

### Key user journeys
1. Install SecuriON and run `securion doctor`.
2. Configure a target and authorized scope.
3. Run safe code/static checks without network activity.
4. Run passive web checks against a local or authorized staging URL.
5. Run explicitly approved active checks with bounded scope and request budget.
6. Analyze an Android APK statically.
7. Connect an emulator/device for runtime testing after explicit confirmation.
8. Review findings, inspect sanitized evidence, export a report, and compare later scans.

## 6. Product requirements

### P0 — Phase 1 foundation
- Installable Python package using `src/` layout.
- CLI help/version.
- Environment and dependency diagnostic (`doctor`).
- YAML configuration with schema validation.
- Target/scope model, authorization record, and scan policy.
- Common Scan, Finding, Evidence, ToolRun, and Asset data models.
- SQLite metadata store with migrations.
- JSON serialization and empty report export.
- Structured logging with redaction.
- Unit tests and documentation.

### P1 — first usable security assessment
- Web passive assessment and HTTP security configuration checks.
- Source-code SAST adapter(s), secrets scanning, dependency analysis.
- Android APK static analysis and manifest/permission checks.
- ZAP and MobSF adapters.
- HTML and JSON report.
- Finding deduplication and status normalization.

### P2 — advanced assessment
- Bounded active web/API tests.
- Android emulator/device-assisted runtime checks.
- Authentication/authorization workflow test plans.
- Evidence validation and confidence scoring.
- PDF reports, scan comparison, CI output.
- Plugin SDK and custom rule packs.

## 7. Functional requirements

### FR-01 CLI
Commands must be discoverable through help. Invalid arguments return actionable errors and non-zero exit codes. Machine-readable output must be available for automation.

### FR-02 Doctor
Report Python version, OS, package version, configuration validity, database health, and availability/version of optional tools. Missing optional tools must not crash the CLI.

### FR-03 Scope and authorization
Active network testing requires:
- explicit authorization acknowledgement;
- exact target host(s), scheme, ports, and optional path prefixes;
- excluded hosts/paths;
- request/time/concurrency limits;
- test profile and allowed test categories;
- an expiry or test window where appropriate.

The engine must refuse out-of-scope redirects and discovered links. Scope must be rechecked before every request.

### FR-04 Source-code assessment
Accept a local directory or repository checkout. Do not execute project code during static checks. Respect ignore/exclusion files and avoid reading secrets into logs. Report which files were scanned and skipped.

### FR-05 Web/API assessment
Support a URL or API base URL. Distinguish passive checks from active tests. Never assume an API is in scope just because a mobile app references it; require the owner to confirm the API scope.

### FR-06 Android assessment
Support APK static analysis first. Source analysis is a separate mode. Runtime testing requires a connected authorized emulator/device and clear user confirmation. Do not claim an APK-only static scan covers runtime behavior.

### FR-07 Findings
Each finding must include stable ID, title, affected asset/location, description, severity, confidence, validation status, evidence references, remediation, source tool/rule, and applicable standards mapping.

### FR-08 Reporting
Generate JSON and HTML initially; PDF may follow. Reports must state scan scope, timestamp, tool versions, profile, skipped tests, limitations, and whether each test was run, not run, inconclusive, or unsupported.

### FR-09 Privacy
Evidence is sanitized by default. User must opt in before retaining sensitive artifacts. Local data retention and deletion must be documented.

## 8. Non-functional requirements

- Cross-platform behavior for core CLI on Windows and Linux.
- No shell command concatenation from untrusted input.
- Bounded memory, timeouts, and request budgets.
- Deterministic serialization and stable finding identifiers where possible.
- Graceful handling of missing tools and partial failures.
- Unit-testable interfaces and mockable external processes.
- Accessibility of CLI output: meaningful text, no color-only status.
- Clear licensing inventory for bundled or invoked third-party tools.
- No telemetry by default.

## 9. Success metrics

Measure, do not pre-claim:
- precision, recall, F1, false-positive rate on a labeled fixture corpus;
- percentage of tests with usable evidence;
- scan completion rate and runtime;
- percentage of findings with actionable remediation;
- reproducibility across repeated runs;
- number of supported checks actually implemented and validated;
- successful installation/doctor runs on supported OS matrix.

## 10. Risks and assumptions

- External scanners may require separate services, containers, Java, Android SDK, or OS-specific setup.
- Dynamic Android analysis can vary by emulator image, Android version, app signing, and instrumentation constraints.
- Static analysis cannot reliably infer every runtime or business-logic flaw.
- Authentication and authorization testing require test accounts and explicit role/workflow definitions.
- Tool output and rulesets change; version pinning and adapter compatibility tests are required.
- “Secure” is not a valid conclusion from a finite scan; reports must say “no findings detected by the tests executed.”

## 11. Release criteria

A release must include a supported OS matrix, installation instructions, threat/safety documentation, test evidence, known limitations, third-party licenses, and a changelog. Do not publish a feature as supported until an end-to-end test demonstrates it.
