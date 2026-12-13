"""Same token from the operating system entropy pool. The rule stays quiet."""

import secrets


def session_token() -> str:
    return str(secrets.randbelow(900000) + 100000)
