"""Same payload as data only. The rule must stay quiet here."""

import json


def load(blob: bytes):
    return json.loads(blob)
