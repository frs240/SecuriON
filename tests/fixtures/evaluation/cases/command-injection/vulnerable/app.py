"""Case: shell invocation with user input. CWE-78."""

import subprocess


def run(user_input: str):
    return subprocess.run("echo " + user_input, shell=True, check=False)
