"""Case: certificate verification turned off for an outbound call. CWE-295."""

import requests


def fetch(url: str) -> str:
    return requests.get(url, verify=False, timeout=5).text
