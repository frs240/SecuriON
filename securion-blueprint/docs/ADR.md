# Architecture Decision Records

## ADR-001: Python CLI
**Status:** Proposed  
**Decision:** Use Python and Typer for the first implementation.  
**Context:** Cross-platform CLI, integration with Python libraries and external scanner processes, accessible development workflow.  
**Consequences:** Package/runtime management and optional native dependencies must be documented.

## ADR-002: Modular monolith with adapters
**Status:** Proposed  
**Decision:** One installable application with strict module boundaries and scanner adapters.  
**Context:** Early project should remain maintainable without distributed-system overhead.  
**Consequences:** Adapter contracts and normalized findings are critical; future extraction remains possible.

## ADR-003: Separate target modes
**Status:** Proposed  
**Decision:** Treat web, API, codebase, Android APK, Android source, and Android runtime as distinct target types.  
**Context:** They expose different attack surfaces and require different evidence.  
**Consequences:** Reports must not imply APK scan covered backend or runtime.

## ADR-004: Local-first, opt-in external services
**Status:** Proposed  
**Decision:** Store metadata/evidence locally and do not upload source or artifacts without explicit consent.  
**Context:** Source code and APKs can contain confidential data.  
**Consequences:** Some advisory checks may need explicit network access and must disclose data sent.

## ADR-005: Evidence and validation state
**Status:** Proposed  
**Decision:** Separate severity, confidence, execution state, and validation status.  
**Context:** Scanner matches are not always confirmed vulnerabilities.  
**Consequences:** More detailed result model, but less misleading reporting.

## ADR-006: Initial platform scope
**Status:** Proposed  
**Decision:** Windows and Linux CLI hosts; web and Android targets. iOS deferred.  
**Context:** Keep initial scope achievable and testable.  
**Consequences:** Android dynamic workflows may require documented Linux/VM setup; macOS support can be evaluated later.


## ADR-005: Two-choice interactive menu and unified engine/report model

**Decision:** The interactive home menu exposes only Web Application Pentest and Mobile Application Pentest. API and source-code workflows are nested under the relevant application type; utility commands remain available outside the assessment menu.

**Decision:** OWASP ZAP and MobSF are optional adapters to their official engines, not reimplementations. SecuriON records engine versions, execution states, rule identifiers, and references to original outputs. Feature parity is never assumed.

**Decision:** Terminal output and HTML/JSON reports are rendered from the same persisted scan result. Source-code findings carry structured relative file paths and line/column ranges whenever the source engine provides them. Missing locations are explicitly marked unavailable.
