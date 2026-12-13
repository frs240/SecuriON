"""Case: user-controlled text marked safe, then returned. CWE-79."""

from flask import Flask, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/hello")
def hello() -> str:
    name = request.args.get("name", "")
    return Markup(f"<h1>Hello {name}</h1>")
