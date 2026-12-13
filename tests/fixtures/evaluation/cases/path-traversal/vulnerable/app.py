"""Case: a filename from the request joined onto a base directory. CWE-22."""

import os

UPLOADS = "/srv/uploads"


def read(request) -> str:
    name = request.args["file"]
    with open(os.path.join(UPLOADS, name)) as handle:
        return handle.read()
