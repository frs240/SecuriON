# Quality, Verification, and Research Evaluation

## 1. Testing layers

### Unit tests
- Scope parser and matcher.
- Finding normalization/fingerprinting.
- Severity/confidence mapping.
- Redaction.
- Archive path validation and file limits.
- Config validation.
- Database repositories and migrations.
- Exit-code mapping.
- CLI argument validation.

### Integration tests
- Fake scanner adapter with deterministic JSON.
- ZAP/MobSF adapter contract tests using mocked services.
- SQLite persistence.
- Report generation with malicious HTML strings.
- Tool missing, timeout, malformed output, partial result, and cancellation.

### End-to-end tests
Use intentionally vulnerable applications in an isolated local lab. Include fixed versions to measure false positives. Never use random public websites as a benchmark.

## 2. Ground truth methodology

For every test case record:
- test case ID;
- target fixture and exact version/hash;
- vulnerability class;
- expected vulnerable/fixed state;
- setup prerequisites;
- test method;
- evidence required;
- independent verification method;
- known limitations.

Ground truth should be established independently through code review, fixture design, controlled behavior, or manual verification. Do not use the output of SecuriON itself as ground truth.

## 3. Metrics

Let:
- TP = vulnerable case correctly reported;
- FP = fixed/non-vulnerable case incorrectly reported;
- FN = vulnerable case missed;
- TN = fixed/non-vulnerable case correctly not reported.

Precision = TP / (TP + FP)  
Recall = TP / (TP + FN)  
F1 = 2 × Precision × Recall / (Precision + Recall)  
False Positive Rate = FP / (FP + TN)

If a denominator is zero, report the metric as undefined, not 0 or 100%.

Report metrics per vulnerability category and target type, not only one aggregate score. Separate `potential` from `confirmed` findings. Define the matching rule between finding and test case before evaluation.

Also measure:
- execution success rate;
- scan duration;
- evidence completeness;
- reproducibility;
- adapter failure rate;
- resource usage where relevant.

## 4. Avoid misleading claims

- A clean scan does not prove an application is secure.
- SAST cannot prove runtime behavior.
- DAST only covers routes and states reached by the test.
- APK static analysis does not prove backend security.
- A mobile app's API endpoint must be separately authorized and tested.
- A scanner comparison is not ground truth; tools can share blind spots.
- Do not report “100% accurate” based on a small hand-picked fixture set.

## 5. Research design suggestion

A defensible study could compare SecuriON against established tools on a fixed set of web and Android lab cases. Use identical target versions, documented configurations, and repeatable test conditions. Report per-category confusion matrices and discuss why tools differ. Include limitations and threats to validity.

## 6. Phase 1 quality gates

- All unit tests pass on Windows and Linux.
- Type/lint checks pass.
- Database migration tests pass.
- Scope-policy tests cover allow/deny edges.
- Redaction tests include fake API keys, tokens, passwords, cookies, and private-key blocks.
- HTML report tests ensure user-controlled content is escaped.
- No active network scanning occurs in Phase 1.
