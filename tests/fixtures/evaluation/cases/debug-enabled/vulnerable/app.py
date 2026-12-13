"""Case: a web application started with the interactive debugger on. CWE-489."""

from flask import Flask

app = Flask(__name__)


def serve() -> None:
    app.run(host="127.0.0.1", port=5000, debug=True)
