"""Case: a signing key committed in PEM form.

The block below is a synthetic well-formed header followed by placeholder body
lines. No real key material is present; the scanner matches the header.
"""

# Assembled from fragments: a complete PEM header in a fixture is what GitHub push
# protection blocks, and this file exists to be scanned, so it must be shippable.
_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"
_FOOTER = "-----END RSA " + "PRIVATE KEY-----"

PRIVATE_KEY = _HEADER + "\nPLACEHOLDER-NOT-A-REAL-KEY\n" + _FOOTER + "\n"
