"""Case: hostile payload deserialised into objects. CWE-502."""

import pickle


def load(blob: bytes):
    return pickle.loads(blob)
