"""Same digest, collision-resistant. The rule must stay quiet here."""

import hashlib


def checksum(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()
