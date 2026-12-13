"""The key is loaded from a path outside the repository. The rule stays quiet."""

from pathlib import Path

PRIVATE_KEY_PATH = Path("/etc/securion/signing.pem")


def load_key() -> bytes:
    return PRIVATE_KEY_PATH.read_bytes()
