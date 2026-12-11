# SecuriON CLI User Experience and Interaction Specification

**Status:** Proposed UX specification for implementation  
**Applies to:** Web, API, codebase, Android APK, Android source, Android runtime  
**Design principle:** Hybrid CLI — direct commands for automation and an interactive wizard for guided use.

## 1. UX decision

SecuriON MUST support two equivalent interaction styles:

1. **Interactive mode:** running `securion` opens a guided terminal menu.
2. **Direct command mode:** users provide all required options in a single command.

Both modes MUST call the same application services and policy checks. The wizard must not have weaker authorization, scope, or safety rules than direct commands.

Use Typer for command parsing and Rich for panels, tables, progress, prompts, and terminal styling. Provide a plain-text/no-color mode for CI and terminals that do not support rich rendering.

## 2. Startup screen

When invoked with no arguments in an interactive terminal, show:
- SecuriON ASCII wordmark (optional; support `--no-banner`);
- version and concise product description;
- menu entries:
  1. Web application assessment
  2. API assessment
  3. Android application assessment
  4. Source-code security analysis
  5. Dependency and secrets analysis
  6. Scan history
  7. Report management
  8. Environment diagnostics (`doctor`)
  0. Exit

Do not show an interactive menu when stdin/stdout is not a TTY. In non-interactive contexts, show help and exit with a clear message.

## 3. Interactive wizard flow

### 3.1 Web
1. Choose target mode:
   - Running application URL
   - Source code directory
   - Combined URL + source code (only when both are supplied and independently configured)
2. Ask for URL or local path.
3. Ask for profile: `static`, `passive`, `standard`, `custom`.
4. Explain which checks each profile actually runs.
5. Collect or select authorization scope for network activity.
6. Display exact target, exclusions, test categories, request/time limits, and whether any active checks will run.
7. Require explicit confirmation before active tests.
8. Run assessment and display live status.
9. Show summary and offer report export.

### 3.2 API
1. Ask for API base URL or API specification file (OpenAPI support is a later capability).
2. Ask whether API is owned/authorized and obtain scope.
3. Select passive or bounded active profile.
4. Ask for test account configuration only if authentication testing is selected. Never prompt for passwords that will be persisted in plaintext; prefer environment variables or a credential store.
5. Display routes discovered, excluded paths, request budget, and planned test categories.
6. Require explicit confirmation for active tests.
7. Run, summarize, and export.

### 3.3 Android
Choose one target mode:
- APK file analysis;
- Android source directory analysis;
- runtime assessment on a selected emulator/device;
- combined static + runtime assessment (each stage separately confirmed).

APK mode:
1. Ask for APK path.
2. Validate file type, size, and archive safety.
3. Select static profile.
4. Show whether MobSF/JADX/APKTool adapters are available.
5. Run static checks; report unavailable adapters as `NOT_RUN` or `UNSUPPORTED`, never as pass.

Source mode:
1. Ask for Android project directory.
2. Detect Gradle, Kotlin/Java, manifests, and lockfiles.
3. Select source/static checks.
4. Run supported SAST, secrets, dependency, manifest, and Android-specific rules.

Runtime mode:
1. Run `doctor` checks for ADB and emulator/device access.
2. List connected devices with model/serial details that are safe to display.
3. Require explicit device selection.
4. Ask for package identifier or app launch target.
5. Explain device changes (install/launch/proxy/instrumentation) before performing them.
6. Require confirmation before installation, launch, instrumentation, or traffic interception.
7. Use a dedicated test emulator/device; do not inspect unrelated personal data.
8. Backend/API tests are a separate target and require a separately approved API scope.

### 3.4 Codebase
1. Ask for project path.
2. Detect languages and package manifests.
3. Ask whether to include dependency and secrets analysis.
4. Show files/directories excluded by ignore rules.
5. Run static checks without executing project code.
6. Display findings with file and line references where available.
7. Label uncertain authorization/business-logic patterns as `NEEDS_REVIEW`.

## 4. Direct command examples

Commands below are intended interface designs, not proof that they are implemented.

### Web URL
```bash
securion web scan --url http://127.0.0.1:3000 --profile passive
```

### Web source code
```bash
cd my-web-project
securion code scan --path . --profile static
```

### Combined web assessment
```bash
securion web scan \
  --url http://127.0.0.1:3000 \
  --source ./ \
  --profile passive
```
The combined form is optional. If implemented, URL and source analysis must be recorded as separate test surfaces and report coverage separately.

### API
```bash
securion api scan \
  --base-url http://127.0.0.1:8000 \
  --scope ./authorized-api-scope.yaml \
  --profile passive
```

### Android APK
```bash
securion mobile scan --apk ./app/build/outputs/apk/debug/app-debug.apk
```

### Android source
```bash
cd android-project
securion mobile source --path . --profile static
```

### Android runtime
```bash
adb devices
securion mobile runtime --device emulator-5554 --package com.example.app
```
Runtime command must still show a preflight summary and request confirmation for actions that change device state.

### Dependency and secret checks
```bash
securion code scan --path . --checks dependencies,secrets
```

### Reports
```bash
securion scan list
securion report show <scan-id>
securion report export <scan-id> --format html
securion report export <scan-id> --format json
```

## 5. Profile definitions

Profiles are presets; each adapter must declare the actual checks it executes.

- `static`: local source/artifact analysis only; no target network traffic.
- `passive`: bounded observation and passive checks; no state-changing payloads.
- `standard`: selected bounded active checks, only with explicit authorization and scope.
- `custom`: user-selected check groups, still subject to all global safety limits.

Never describe `standard` as exhaustive. Display a plan of exact tests before execution.

## 6. Preflight and confirmation screen

Before any network-active or device-mutating operation, show:
- target(s) and target type;
- authorization status and scope file/record;
- included and excluded hosts/paths/components;
- profile and exact test groups;
- request/time/concurrency budgets;
- accounts/devices to be used (without secrets);
- potentially state-changing actions;
- external tools and versions;
- tests that cannot run due to missing dependencies.

For active network tests, require explicit confirmation such as `--confirm-authorized` in non-interactive mode or a typed confirmation in interactive mode. Confirmation never bypasses scope checks or safety limits.

## 7. Live scan display

Use a Rich table or progress display with:
- scan ID;
- target and profile;
- current adapter/check;
- state: `PASS`, `FINDING`, `NOT_RUN`, `INCONCLUSIVE`, `ERROR`, `UNSUPPORTED`, `RUNNING`, `WAITING`;
- elapsed time and bounded progress where measurable;
- findings count by severity.

Do not invent percentage progress if adapters cannot report meaningful progress. In that case show current step and completed/total checks.

Do not print raw secrets, full cookies, access tokens, private keys, or full sensitive response bodies. Findings should appear only after the relevant check produces evidence.

Support Ctrl+C cancellation. Persist partial results and mark scan `cancelled` or `partial`; do not present it as a completed clean scan.

## 8. End-of-scan summary

Show:
- completed/partial/failed/cancelled status;
- tests executed, not run, errored, and unsupported;
- findings by severity and validation status;
- top finding titles and affected locations;
- report path and scan ID;
- explicit limitations.

Required disclaimer:
“No findings detected by the checks executed does not prove the target is secure.”

## 9. Exit codes and CI

Use the exit-code contract in `CLI_AND_DATA_CONTRACTS.md`. Provide:
- `--format json` for machine output;
- `--no-color`;
- `--quiet` and `--verbose`;
- stable exit codes;
- no interactive prompt in CI;
- clear failure if required confirmation or scope is missing.

## 10. Usability and accessibility

- Use numbered menu options plus readable labels.
- Always show keyboard/input expectations.
- Provide Back and Cancel options in wizard steps.
- Support Ctrl+C.
- Never rely on color alone to communicate severity/status.
- Use plain text fallbacks.
- Keep terminal width responsive; truncate long paths safely but allow detail view.
- Never hide errors behind progress animations.
- Keep menu navigation simple; do not ask users to manually enter test payloads.

## 11. Implementation acceptance criteria

- `securion` opens a menu only in an interactive TTY.
- `securion --help` remains available and does not show the wizard.
- Every wizard flow produces the same validated command model as the direct CLI.
- Invalid paths, URLs, profiles, scopes, and device IDs are rejected clearly.
- Active tests cannot run without explicit authorization and a valid bounded scope.
- Runtime Android operations require device selection and preflight confirmation.
- Scan progress reflects actual adapter states.
- Cancellation preserves partial results and correct status.
- Secret redaction applies to terminal, logs, and reports.
- Tests cover interactive prompts with CliRunner and direct command behavior.
- Documentation includes examples for PowerShell, Windows CMD, Bash, and zsh where quoting differs.


## 10. Simplified top-level menu (required)

The interactive home screen MUST show only:
- `[1] Web Application Pentest`
- `[2] Mobile Application Pentest`
- `[0] Exit`

Do not show API, source-code, dependency, secrets, history, reports, or doctor as additional top-level assessment choices. These capabilities belong inside the relevant Web or Mobile workflow, or remain available as direct/utility commands.

Web workflow may include URL assessment, in-scope API assessment, and web repository/source-code analysis. Mobile workflow may include APK analysis, Android source-code analysis, and authorized runtime assessment through a selected emulator/device.

The direct CLI may retain explicit subcommands for automation, but the interactive menu must remain limited to the two choices above.
