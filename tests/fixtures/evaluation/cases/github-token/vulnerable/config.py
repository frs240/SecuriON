"""Case: a live credential committed to the repository. CWE-798.

The token is a synthetic string that matches the shape of the real one and is not
valid anywhere. This file is a fixture, not a leak.
"""

# Assembled from fragments: a complete token literal is what GitHub push protection
# blocks, and this file exists to be detected, so it has to be shippable.
GITHUB_TOKEN = "ghp_" + "000000000000000000000000000000000000"  # noqa: S105
