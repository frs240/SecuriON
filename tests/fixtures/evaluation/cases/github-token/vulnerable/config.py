"""Case: a live credential committed to the repository. CWE-798.

The token is a synthetic string that matches the shape of the real one and is not
valid anywhere. This file is a fixture, not a leak.
"""

GITHUB_TOKEN = "<removed-from-history>"  # noqa: S105
