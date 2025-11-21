"""Optional simple Flask dashboard to view latest alerts.

Renamed from web_dashboard.py to match requested layout.
"""
from flask import Flask, jsonify, render_template_string
import os

ALERTS_LOG = os.path.join(os.path.dirname(__file__), "logs", "alerts.log")

app = Flask(__name__)

TEMPLATE = """
<!doctype html>
<title>IDS Alerts</title>
<h1>Latest IDS Alerts</h1>
<pre id="alerts">{{ alerts }}</pre>
"""


def tail(file_path: str, lines: int = 200) -> str:
    if not os.path.exists(file_path):
        return ""
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        data = f.read().splitlines()
    return "\n".join(data[-lines:])


@app.route("/alerts")
def alerts_api():
    return jsonify({"alerts": tail(ALERTS_LOG, 500).splitlines()})


@app.route("/")
def index():
    return render_template_string(TEMPLATE, alerts=tail(ALERTS_LOG, 200))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
