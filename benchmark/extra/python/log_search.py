import subprocess
from flask import request


def search_logs():
    pattern = request.form["q"]
    out = subprocess.check_output(f"grep {pattern} /var/log/app.log", shell=True)
    return out.decode()
