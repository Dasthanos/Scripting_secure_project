from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/login/done")
def login_done():
    destination = request.args.get("next", "/")
    return redirect(destination)
