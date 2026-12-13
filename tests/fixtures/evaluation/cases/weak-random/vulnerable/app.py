"""Case: a predictable generator used for a session token. CWE-338."""

import random


def session_token() -> str:
    return str(random.randint(100000, 999999))
