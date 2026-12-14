"""Case: a literal credential assigned in source. CWE-798.

The value is a marker, expanded by `securion.evaluation.expand_markers` before the
scan. This case was originally written with the literal inline, which is why it is
worth noting: a fixture that has to be scanned cannot also be a file that must stay
free of credential shapes. The marker resolves both.
"""

DATABASE_PASSWORD = "@@hardcoded-credential@@"  # noqa: S105
