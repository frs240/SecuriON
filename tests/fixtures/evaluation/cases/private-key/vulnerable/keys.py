"""Case: a signing key committed in PEM form.

The block is a marker; `securion.evaluation.expand_markers` expands it to a PEM header
with placeholder body lines before the scan. No real key material exists at any point,
and the file does not carry a literal a secret scanner would share.
"""

PRIVATE_KEY = "@@private-key@@"
