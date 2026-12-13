"""Same call with the trust store intact. The rule must stay quiet here."""

import requests


def fetch(url: str) -> str:
    return requests.get(url, timeout=5).text
