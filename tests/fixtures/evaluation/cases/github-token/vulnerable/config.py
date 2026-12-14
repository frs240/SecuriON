"""Case: a live credential committed to the repository. CWE-798.

The token is a marker, not a literal. `securion.evaluation.expand_markers` replaces it
with a correctly shaped token before the scan, so the detector has something to find
while this file stays safe to publish — a complete token here is what GitHub push
protection rejects.
"""

GITHUB_TOKEN = "@@github-token@@"  # noqa: S105
