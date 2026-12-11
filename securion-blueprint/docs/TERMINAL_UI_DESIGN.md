# SecuriON — Terminal UI & Animation Design Specification

**Document type:** Terminal UI/UX specification  
**Status:** Design requirement for implementation  
**Applies to:** Interactive CLI and direct-command output  
**Primary libraries:** Rich, Typer, Questionary

This document defines the visual presentation and terminal interaction of SecuriON. It does not implement scanning engines. All progress and status indicators must reflect real application or adapter states; never simulate scan activity or fabricate percentages.

## 1. Design goals

- Clean, professional security-tool appearance.
- Easy to understand for both interactive and command-line users.
- Two choices only on the interactive home screen: Web Application Pentest and Mobile Application Pentest.
- Consistent colors, status labels, spacing, and progress behavior.
- Useful output in Windows Terminal, PowerShell, CMD where supported, and common Linux terminals.
- Graceful fallback when color, Unicode, or terminal animation is unavailable.

## 2. Visual identity

Suggested palette (Rich style names):
- Primary brand: `bold cyan`
- Secondary: `bright_blue`
- Success: `bold green`
- Warning: `bold yellow`
- Error: `bold red`
- Muted/help: `dim`
- Critical finding: `bold white on red`
- High finding: `bold red`
- Medium finding: `bold yellow`
- Low finding: `bold cyan`
- Informational: `dim`

Do not use color as the only way to communicate status. Always include readable text such as PASS, FINDING, ERROR, or NOT RUN.

## 3. Startup screen

Show a compact SecuriON wordmark, product description, and version. Avoid excessive animation at startup.

Example:

```text
  ____              _ ____   ___  _   _
 / ___|  ___  ___  | |  _ \ / _ \| \ | |
 \___ \ / _ \/ __| | | |_) | | | |  \| |
  ___) |  __/ (__  | |  _ <| |_| | |\  |
 |____/ \___|\___| |_|_| \_\\___/|_| \_|

       SecuriON Security Assessment
                 v0.1.0

       Authorized testing only
```

If the terminal is too narrow, use a compact one-line header instead of wrapping the logo.

## 4. Interactive home menu

The home menu MUST contain only these assessment choices:

```text
  Select assessment type

  [1] Web Application Pentest
  [2] Mobile Application Pentest
  [0] Exit

  Select an option:
```

Do not add API, source code, dependencies, secrets, history, reports, or doctor as extra top-level assessment choices. Related analysis capabilities belong inside the Web or Mobile workflow. Utility commands may remain available as direct CLI commands.

## 5. Workflow screens

### Web workflow

Present concise steps:
1. Select target input (URL and/or authorized source repository).
2. Configure scope and exclusions.
3. Select safe assessment profile.
4. Check required engines and dependencies.
5. Show a preflight summary.
6. Ask for explicit authorization confirmation before active tests.
7. Run only the checks supported by the installed and configured adapters.

### Mobile workflow

Present concise steps:
1. Select APK, Android source project, or authorized runtime target.
2. Configure scope and exclusions.
3. Select static or runtime-assisted assessment.
4. Check MobSF and any required Android tooling.
5. For runtime testing, show selected device/emulator and package.
6. Ask for explicit confirmation before installing, launching, or instrumenting an app.
7. Run only checks supported by the available environment.

## 6. Loading animations and progress indicators

### 6.1 General rules

Use Rich progress/spinner facilities. Loading indicators must be tied to real work:
- Use a spinner for short tasks with indeterminate duration, such as checking whether ZAP or MobSF is reachable.
- Use a progress bar only when the task exposes a measurable total or meaningful completed count.
- Use a task/status display for long-running engine scans when the engine does not provide reliable percentage progress.
- Never invent a percentage such as 73% when no measurable progress data exists.
- Do not display a perpetual spinner after a task has finished or failed.
- Stop and clear live progress displays cleanly on success, error, and Ctrl+C.
- In non-interactive output, CI, redirected output, or `--no-color` mode, print plain status lines instead of animated terminal control sequences.

### 6.2 Spinner appearance

Preferred spinner: Rich `dots` or `dots12` where supported. Use a short status message that changes only when the underlying task state changes.

Examples:

```text
⠋ Checking OWASP ZAP availability...
⠙ Connecting to MobSF...
⠹ Validating target scope...
⠸ Preparing scan configuration...
```

If Unicode rendering is unreliable, fallback to:

```text
[....] Checking OWASP ZAP availability...
[..  ] Connecting to MobSF...
```

Do not animate every character or use distracting flashing effects.

### 6.3 Progress bar appearance

Use a progress bar only when the adapter reports meaningful progress or SecuriON is processing a known number of local items.

Example:

```text
Source analysis  ━━━━━━━━━━━━━━━╸━━━━━━  68%  34/50 files
```

The percentage and counts must come from actual completed work. If total work is unknown, show an indeterminate task status instead.

### 6.4 Multi-engine scan status

Show each engine independently. Example values below are illustrative UI examples, not actual scan results:

```text
SECURION SCAN
Target: http://127.0.0.1:3000
Scan ID: SCN-EXAMPLE

[RUNNING] Web assessment

  [DONE]     Scope validation
  [DONE]     OWASP ZAP connection
  [RUNNING]  OWASP ZAP passive scan
  [WAITING]  Source code analysis
  [SKIPPED]  MobSF (not applicable to web target)

Elapsed: 00:00:18
```

Use truthful state labels:
- WAITING
- RUNNING
- DONE
- FINDINGS
- SKIPPED
- NOT RUN
- ERROR
- CANCELLED

A scan adapter's status must be obtained from the adapter/orchestrator. Do not infer success merely because a process was launched.

### 6.5 Completion animation

Do not play a long celebratory animation. On completion, stop the spinner and show a brief static result header:

```text
✓ Scan completed
```

If findings exist, do not imply that the target is secure. Say that the assessment completed and report the findings.

## 7. Finding presentation in terminal

Use compact, readable panels. Example data is illustrative:

```text
FINDING 01  HIGH  POTENTIAL

Title       : SQL Injection
Target      : http://127.0.0.1:3000
Location    : src/controllers/user.py:42
Rule        : example-rule-id
Engine      : Source Analyzer
Confidence  : Medium

Evidence:
  User-controlled input is concatenated into a SQL query.

Recommendation:
  Use parameterized queries and validate input.
```

For source code, show file path and line range whenever the engine provides them. If not available, explicitly display `Location: unavailable`. Do not fabricate line numbers.

For large result sets, show a configurable number of top findings and point to the full report for the rest.

## 8. Final summary screen

Example only:

```text
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃              SECURION SCAN SUMMARY            ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛

Target       : http://127.0.0.1:3000
Scan ID      : SCN-EXAMPLE
Status       : COMPLETED WITH FINDINGS

Critical     : 0
High         : 2
Medium       : 3
Low          : 1
Info         : 4

Checks:
  Completed  : 18
  Not run    : 5
  Errors     : 1

Reports:
  HTML       : reports/SCN-EXAMPLE/index.html
  JSON       : reports/SCN-EXAMPLE/report.json
  Raw engine : reports/SCN-EXAMPLE/raw/

Note: A completed scan does not mean the application is secure.
```

Terminal output and saved reports must be rendered from the same persisted scan result. Generating a report must not launch another scan.

## 9. Error and cancellation states

Examples:

```text
[ERROR] OWASP ZAP is not reachable.
        Check that ZAP is installed and its local service is running.
        Related checks: NOT RUN
```

```text
[CANCELLED] Scan interrupted by user.
Partial results have been saved:
reports/SCN-EXAMPLE/
```

Do not discard partial findings after Ctrl+C. Clearly distinguish cancelled scans from completed scans.

## 10. Accessibility and compatibility

- Respect terminal width; avoid tables that become unreadable on narrow screens.
- Support `--no-color` and non-TTY output.
- Use ASCII fallbacks when Unicode symbols cannot be rendered.
- Do not rely on color alone for severity or status.
- Keep animation modest to reduce flicker and terminal noise.
- Ensure logs and redirected output do not contain terminal escape sequences.
- Keep progress output concise; do not print a new line for every polling cycle.

## 11. Suggested implementation components

- Rich `Console` for terminal output.
- Rich `Panel`, `Table`, `Text`, and `Columns` for layout.
- Rich `Spinner`/`Status` for indeterminate short tasks.
- Rich `Progress` for measurable progress.
- Questionary for interactive choices.
- Typer for direct commands and options.

Keep presentation code separate from scanning engines. UI components should receive structured events or status objects from the orchestrator; they must not decide whether a scan succeeded.

## 12. Acceptance criteria

- Interactive home screen contains exactly Web, Mobile, and Exit.
- Loading indicator appears during genuine long-running or indeterminate work.
- Progress percentages are shown only when measurable.
- ZAP and MobSF statuses reflect actual adapter states.
- Spinner stops on success, failure, and cancellation.
- Terminal output has a useful plain-text fallback.
- Findings show source file and line range when provided by the engine.
- Terminal summary and HTML/JSON reports use the same scan result.
- UI tests cover narrow terminal width, non-TTY output, no-color mode, engine unavailable, scan error, and Ctrl+C.
- No mock result is presented as a real security finding.
