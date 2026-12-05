import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    target = request.args.get("url", "")
    page = requests.get(target, timeout=5)
    return page.text[:500]
