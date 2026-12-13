"""Case: a broken digest used for integrity. CWE-327."""

import hashlib


def checksum(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()
