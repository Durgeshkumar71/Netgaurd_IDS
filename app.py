"""
NetGuard IDS — Flask Dashboard Backend
========================================
Run:
    pip install flask
    python app.py

Then open:  http://127.0.0.1:5000
"""

import time
import random
import threading
from datetime import datetime, timedelta
from collections import deque
from flask import Flask, render_template, jsonify

app = Flask(__name__)

# ── In-memory alert store (replace with SQLite for persistence) ──
MAX_ALERTS = 200
alerts = deque(maxlen=MAX_ALERTS)
stats = {
    "total"   : 0,
    "dos"     : 0,
    "probe"   : 0,
    "r2l"     : 0,
    "u2r"     : 0,
    "normal"  : 0,
}

ATTACK_COLORS = {
    "dos"    : "red",
    "probe"  : "amber",
    "r2l"    : "orange",
    "u2r"    : "purple",
    "normal" : "green",
}

ATTACK_DESCRIPTIONS = {
    "dos"    : "Denial of Service",
    "probe"  : "Network Probe / Scan",
    "r2l"    : "Remote to Local",
    "u2r"    : "User to Root",
    "normal" : "Normal Traffic",
}

PROTOCOLS = ["TCP", "UDP", "ICMP"]
SERVICES  = ["http", "ftp", "ssh", "smtp", "dns", "telnet", "pop3", "irc"]
FLAGS     = ["SF", "S0", "REJ", "RSTO", "S1", "S2", "S3", "OTH"]


def make_alert(attack_type=None):
    """Generate one simulated alert (replace with real ML output)."""
    if attack_type is None:
        # Weighted random — mostly normal, occasional attacks
        weights = [0.55, 0.20, 0.12, 0.08, 0.05]
        attack_type = random.choices(
            ["normal", "dos", "probe", "r2l", "u2r"], weights=weights
        )[0]

    src_ip  = f"192.168.{random.randint(0,255)}.{random.randint(1,254)}"
    dst_ip  = f"10.0.{random.randint(0,10)}.{random.randint(1,50)}"
    port    = random.choice([22, 23, 25, 53, 80, 443, 3306, 8080])
    proto   = random.choice(PROTOCOLS)
    service = random.choice(SERVICES)
    flag    = random.choice(FLAGS)
    confidence = round(random.uniform(0.72, 0.99), 2)
    severity   = (
        "critical" if attack_type == "u2r" else
        "high"     if attack_type in ("dos", "r2l") else
        "medium"   if attack_type == "probe" else
        "info"
    )

    alert = {
        "id"          : stats["total"] + 1,
        "timestamp"   : datetime.now().strftime("%H:%M:%S"),
        "src_ip"      : src_ip,
        "dst_ip"      : dst_ip,
        "port"        : port,
        "protocol"    : proto,
        "service"     : service,
        "flag"        : flag,
        "attack_type" : attack_type,
        "label"       : ATTACK_DESCRIPTIONS[attack_type],
        "confidence"  : confidence,
        "severity"    : severity,
        "color"       : ATTACK_COLORS[attack_type],
    }
    return alert


def simulate_traffic():
    """
    Background thread: emit one packet every 1–3 seconds.
    Replace this loop with real ML inference from sniffer.py.
    """
    while True:
        alert = make_alert()
        alerts.appendleft(alert)
        stats["total"] += 1
        stats[alert["attack_type"]] += 1
        time.sleep(random.uniform(1.0, 3.0))


# Start simulation thread
t = threading.Thread(target=simulate_traffic, daemon=True)
t.start()


# ── Routes ──────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/alerts")
def api_alerts():
    """Return the 50 most recent alerts as JSON."""
    return jsonify(list(alerts)[:50])


@app.route("/api/stats")
def api_stats():
    """Return aggregated counts and attack-type breakdown."""
    total = stats["total"] or 1   # avoid division by zero
    breakdown = [
        {
            "type"       : k,
            "label"      : ATTACK_DESCRIPTIONS[k],
            "count"      : stats[k],
            "percent"    : round(stats[k] / total * 100, 1),
            "color"      : ATTACK_COLORS[k],
        }
        for k in ["dos", "probe", "r2l", "u2r", "normal"]
    ]
    return jsonify({
        "total"     : stats["total"],
        "threats"   : stats["total"] - stats["normal"],
        "breakdown" : breakdown,
    })


@app.route("/api/timeline")
def api_timeline():
    """
    Return per-minute threat counts for the last 10 minutes
    (simulated — replace with DB queries in production).
    """
    now = datetime.now()
    timeline = []
    for i in range(9, -1, -1):
        t_label = (now - timedelta(minutes=i)).strftime("%H:%M")
        timeline.append({
            "time"   : t_label,
            "threats": random.randint(0, 8),
            "normal" : random.randint(10, 40),
        })
    return jsonify(timeline)


if __name__ == "__main__":
    print("\n  NetGuard IDS Dashboard")
    print("  Running at → http://127.0.0.1:5000\n")
    app.run(debug=True, use_reloader=False)
