"""Same command, no shell. The rule must stay quiet here."""

import subprocess


def run(user_input: str):
    return subprocess.run(["echo", user_input], shell=False, check=False)
