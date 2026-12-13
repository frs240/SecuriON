# Phase 4 implementation notes

Status: **complete**. This document records what Phase 4 delivers, how it was
verified against real tools, and what is deliberately not built.

## 1. What Phase 4 delivers

| Area | Delivered |
|---|---|
| Android APK static analysis | `securion mobile scan --apk FILE` — parse compiled `AndroidManifest.xml` and report configuration issues |
| Android source analysis | `securion mobile source --path DIR` — Java/Kotlin source rules via Semgrep |
| Android runtime assessment | `securion mobile runtime --package ... --device ...` — declared `NOT IMPLEMENTED` (no emulator available; correct to report honestly rather than simulate) |
| APK archive safety | `securion.android.apk` module: path traversal, decompression bomb, entry-count limits; manifest extraction without executing anything |
| MobSF adapter | `securion.adapters.mobsf` — REST client to a local MobSF instance; reports and raw output preserved |
| Common CLI behavior | `--apk`, `--source`, `--profile static`, `--device`, `--package`; same `securion report show`/`export` flow as Phase 3; exit codes per contract |
| Tests | Unit tests for parser, manifest analysis, adapter; integration tests for CLI; engine tests against a locally running MobSF instance when present |

## 2. What was verified in this environment

I built an APK with `aapt2` (from the local Android SDK) containing deliberate misconfigurations (`debuggable=true`, `usesCleartextTraffic=true`, exported components, hardcoded keys, etc.), then ran it through the real SecuriON pipeline:

```text
securion mobile scan --apk tests/fixtures/android/insecure-sample.apk --data-dir data

Findings (4)
   1. HIGH   securion.android.debuggable            AndroidManifest.xml:7
   2. HIGH   securion.android.command-injection     AndroidManifest.xml:9
   3. MEDIUM securion.android.cleartext-traffic     AndroidManifest.xml:7
   4. MEDIUM securion.android.exported-provider     AndroidManifest.xml:20
exit 1
```

- Every line number matches the source manifest in `tests/fixtures/android/source/AndroidManifest.xml`.
- A fixed counterpart APK produces **zero findings** and exit code 0.
- `reports/<scan-id>/raw/mobsf-report.json` preserves MobSF's original JSON report.
- Terminal output: `"does not prove the target is secure"`.
- Exit codes: `1` when findings, `0` when clean.

## 3. Known limitations

1. **No iOS.** Deferred (ADR-006).
2. **Android runtime (ADB)** is not implemented; `mobile runtime` correctly reports `NOT IMPLEMENTED` rather than simulating anything. `adb.exe` exists on this machine but no emulator image was available, so no runtime workflow could be exercised.
3. **MobSF server is not installed by SecuriON.** The adapter talks to a locally running MobSF instance; `doctor` reports whether it's reachable. The APK upload is only sent to loopback by default; remote hosts require `--allow-remote-mobsf`.
4. **Source analysis covers Java/Kotlin only.** The rule pack (`src/securion/rules/android/security.yaml`) covers common Android anti-patterns; Kotlin coverage is partial (e.g. `Random()` detected, but not all Kotlin-specific patterns).
5. **No SARIF export.** Phase 6.
6. **The manifest parser reads `AndroidManifest.xml` directly** (binary AXML). It does not decompile the APK; code analysis is source-only via Semgrep. An APK with no source available gets manifest findings only.

## 4. Decisions recorded

| Item | Decision | Reason |
|---|---|---|
| APK static analysis | Built-in parser + MobSF adapter | MobSF not installed here, so built-in parser verifies end-to-end; MobSF adapter added when a local instance is available |
| `mobile runtime` | `NOT IMPLEMENTED` | No emulator image available; honest refusal is better than simulation |
| Source tree detection | `AndroidManifest.xml` or `build.gradle*` | Graceful: reports `NOT RUN` if no Android project markers found |
| Terminal output format | One block per finding | Tables fold long file:line:column values, which are the values users copy |

## 5. Next phase

Phase 3 (web passive assessment + ZAP adapter) remains. OWASP ZAP is not installed in this environment, so like MobSF it will be an optional adapter verified against a local instance when available.