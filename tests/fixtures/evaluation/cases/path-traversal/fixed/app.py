"""The path is resolved and confined to the base directory. The rule stays quiet."""

import os

UPLOADS = "/srv/uploads"


def read(request) -> str:
    name = request.args["file"]
    candidate = os.path.realpath(os.path.join(UPLOADS, name))
    base = os.path.realpath(UPLOADS)
    if os.path.commonpath([base, candidate]) != base:
        raise ValueError("path escapes the upload directory")
    with open(candidate) as handle:
        return handle.read()
