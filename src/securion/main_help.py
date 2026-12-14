"""Root help text, including the exit-code contract (CLI_AND_DATA_CONTRACTS.md)."""

from __future__ import annotations

from securion.core.exit_codes import EXIT_CODE_HELP

ROOT_HELP = f"""
SecuriON - unified web & Android application security assessment CLI.

Interactive mode
  Run `securion` with no arguments in a terminal to open the menu:
    [1] Web Application Pentest
    [2] Mobile Application Pentest
    [0] Exit
  Outside a terminal, help is printed instead of prompting.

Illustrative assessment commands (`mobile runtime` reports NOT_IMPLEMENTED):
  securion web scan --url https://staging.example.test --profile passive
  securion api scan --base-url https://api.staging.example.test --profile passive
  securion code scan --path ./repository --profile static
  securion mobile scan --apk ./app-debug.apk --profile static
  securion mobile source --path ./android-project --profile static
  securion mobile runtime --package com.example.app --device emulator-5554

Available now
  securion doctor
  securion config validate --file ./securion.yaml
  securion scope validate --file ./authorized-scope.yaml
  securion code scan --path DIR
  securion web scan --url URL --scope FILE
  securion mobile scan --apk FILE
  securion mobile source --path DIR
  securion scan list
  securion report show SCAN_ID
  securion report export SCAN_ID --format html|json|sarif|pdf
  securion report compare BASELINE_ID CURRENT_ID
  securion report demo
  securion engines list
  securion engines info ENGINE
  securion setup --check
  securion setup ENGINE [--yes|--dry-run]
  securion setup ENGINE --from-url URL --checksum DIGEST --yes
  securion update [--yes|--dry-run]

Available commands
  {{COMMANDS}}

{EXIT_CODE_HELP}

A clean scan does not prove the target is secure: results only describe the
checks actually executed.
""".strip()
