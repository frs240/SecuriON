"""The same greeting rendered through autoescaping. The rule stays quiet."""

from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/hello")
def hello() -> str:
    name = request.args.get("name", "")
    return render_template("hello.html", name=name)
