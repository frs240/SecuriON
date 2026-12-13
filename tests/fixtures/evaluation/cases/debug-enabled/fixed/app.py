"""Debug driven from the environment, off by default. The rule stays quiet."""

import os

from flask import Flask

app = Flask(__name__)


def serve() -> None:
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("DEBUG") == "1")
