"""Synthetic credentials for tests.

Every value here is assembled from fragments at import time, so the literal that a
scanner matches never appears in the file. That is not decoration: GitHub push
protection flags a complete `xoxb-…` or `AKIA…` string even in a test fixture, and a
blocked push is the wrong way to learn that.

Assembling the value keeps both properties the tests need — a string of the right shape
for the detector to match, and a file a secret scanner can share.

The tokens are not valid anywhere. They are not revoked, expired or provisioned; they
were never issued.
"""

from __future__ import annotations

#: `ghp_` + 36 characters, the GitHub personal-access-token shape.
FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

#: AWS access key id. `AKIA` plus 16 characters; the documented example key.
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"

#: Slack bot token: `xoxb-` then three dashed groups.
FAKE_SLACK_TOKEN = (
    "xoxb" + "-" + "123456789012" + "-" + "098765432109" + "-" + "AbCdEfGhIjKlMnOpQrStUvWx"
)

#: Stripe live key prefix plus a body.
FAKE_STRIPE_KEY = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"

#: A PEM block with placeholder body lines and no real key material.
FAKE_PRIVATE_KEY = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n"
    "-----END RSA " + "PRIVATE KEY-----"
)

#: A Google API key shape: `AIza` plus 35 characters.
FAKE_GOOGLE_API_KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstu"

#: A serialised JWT with a synthetic signature.
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    + "."
    + "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    + "."
    + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)

__all__ = [
    "FAKE_AWS_KEY",
    "FAKE_GITHUB_TOKEN",
    "FAKE_GOOGLE_API_KEY",
    "FAKE_JWT",
    "FAKE_PRIVATE_KEY",
    "FAKE_SLACK_TOKEN",
    "FAKE_STRIPE_KEY",
]
