import urllib.request
from flask import request


def read_feed():
    with urllib.request.urlopen(request.args["feed"]) as resp:
        return resp.read(4096)
