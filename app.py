"""
NetGuard IDS — Flask Dashboard Backend
========================================
Run:
    pip install flask
    python app.py

Then open:  http://127.0.0.1:5000
"""

import sys
import time
import random
import threading
import subprocess
import atexit
import csv
import io
import json
from datetime import datetime, timedelta
from collections import deque
from flask import Flask, render_template, jsonify, request, Response

app = Flask(__name__)

# ── In-memory alert store and thread lock ──
MAX_ALERTS = 300
alerts = deque(maxlen=MAX_ALERTS)
data_lock = threading.Lock()

# Data source mode: 'simulation' or 'live'
DATA_SOURCE = "simulation"
LAST_INGEST_TIME = 0.0

stats = {
    "total"      : 0,
    "dos"        : 0,
    "probe"      : 0,
    "r2l"        : 0,
    "u2r"        : 0,
    "normal"     : 0,
    "live_count" : 0,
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
    """Generate one simulated alert (used when simulation mode is active)."""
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
        "time_min"    : datetime.now().strftime("%H:%M"),
        "src_ip"      : src_ip,
        "dst_ip"      : dst_ip,
        "port"        : port,
        "protocol"    : proto,
        "service"     : service,
        "flag"        : flag,
        "attack_type" : attack_type,
        "label"       : ATTACK_DESCRIPTIONS.get(attack_type, "Unknown"),
        "confidence"  : confidence,
        "severity"    : severity,
        "color"       : ATTACK_COLORS.get(attack_type, "green"),
        "source"      : "simulation",
    }
    return alert


def simulate_traffic():
    """
    Background thread: emit one simulated packet every 1.5–3.0 seconds
    only when DATA_SOURCE is 'simulation'. Automatically yields when live
    packets are being ingested.
    """
    while True:
        if DATA_SOURCE != "simulation":
            time.sleep(1.0)
            continue

        with data_lock:
            alert = make_alert()
            alerts.appendleft(alert)
            stats["total"] += 1
            stats[alert["attack_type"]] = stats.get(alert["attack_type"], 0) + 1

        time.sleep(random.uniform(1.5, 3.0))


# Start simulation thread
sim_thread = threading.Thread(target=simulate_traffic, daemon=True)
sim_thread.start()


# ── Routes ──────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/api/alerts")
def api_alerts():
    """Return the 50 most recent alerts as JSON."""
    with data_lock:
        data = list(alerts)[:50]
    return jsonify(data)


@app.route("/api/stats")
def api_stats():
    """Return aggregated counts, mode, and attack-type breakdown."""
    with data_lock:
        total = stats["total"] or 1   # avoid division by zero
        breakdown = [
            {
                "type"       : k,
                "label"      : ATTACK_DESCRIPTIONS[k],
                "count"      : stats.get(k, 0),
                "percent"    : round(stats.get(k, 0) / total * 100, 1),
                "color"      : ATTACK_COLORS[k],
            }
            for k in ["dos", "probe", "r2l", "u2r", "normal"]
        ]
        response = {
            "total"      : stats["total"],
            "threats"    : stats["total"] - stats.get("normal", 0),
            "breakdown"  : breakdown,
            "mode"       : DATA_SOURCE,
            "live_count" : stats.get("live_count", 0),
        }
    return jsonify(response)


@app.route("/api/timeline")
def api_timeline():
    """
    Return per-minute threat and normal traffic counts for the last 10 minutes.
    Aggregates real alerts where available.
    """
    now = datetime.now()
    minute_keys = [(now - timedelta(minutes=i)).strftime("%H:%M") for i in range(9, -1, -1)]
    threats_by_min = {m: 0 for m in minute_keys}
    normal_by_min  = {m: 0 for m in minute_keys}

    with data_lock:
        current_mode = DATA_SOURCE
        for a in alerts:
            m = a.get("time_min")
            if m in threats_by_min:
                if a.get("attack_type") == "normal":
                    normal_by_min[m] += 1
                else:
                    threats_by_min[m] += 1

    timeline = []
    for m in minute_keys:
        t_count = threats_by_min[m]
        n_count = normal_by_min[m]
        # In simulation mode with few items, generate a realistic baseline
        if current_mode == "simulation" and t_count == 0 and n_count == 0:
            t_count = random.randint(0, 4)
            n_count = random.randint(8, 25)

        timeline.append({
            "time"   : m,
            "threats": t_count,
            "normal" : n_count,
        })
    return jsonify(timeline)


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """
    Receive real-time ML alert from sniffer.py and push it to dashboard.
    Automatically switches DATA_SOURCE to 'live'.
    """
    global DATA_SOURCE, LAST_INGEST_TIME

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "No JSON payload provided"}), 400

    attack_type = str(data.get("attack_type", "normal")).lower()
    if attack_type not in ATTACK_DESCRIPTIONS:
        attack_type = "normal"

    confidence = float(data.get("confidence", 0.85))
    severity = (
        "critical" if attack_type == "u2r" else
        "high"     if attack_type in ("dos", "r2l") else
        "medium"   if attack_type == "probe" else
        "info"
    )

    now = datetime.now()
    alert_time = data.get("timestamp") or now.strftime("%H:%M:%S")
    time_min = data.get("time_min") or now.strftime("%H:%M")

    with data_lock:
        DATA_SOURCE = "live"
        LAST_INGEST_TIME = time.time()

        stats["total"] += 1
        stats["live_count"] = stats.get("live_count", 0) + 1
        stats[attack_type] = stats.get(attack_type, 0) + 1
        alert_id = stats["total"]

        alert = {
            "id"          : alert_id,
            "timestamp"   : alert_time,
            "time_min"    : time_min,
            "src_ip"      : str(data.get("src_ip", "0.0.0.0")),
            "dst_ip"      : str(data.get("dst_ip", "0.0.0.0")),
            "port"        : int(data.get("port", 0)),
            "protocol"    : str(data.get("protocol", "TCP")).upper(),
            "service"     : str(data.get("service", "unknown")),
            "flag"        : str(data.get("flag", "SF")),
            "attack_type" : attack_type,
            "label"       : ATTACK_DESCRIPTIONS.get(attack_type, "Unknown"),
            "confidence"  : round(confidence, 3),
            "severity"    : data.get("severity") or severity,
            "color"       : ATTACK_COLORS.get(attack_type, "green"),
            "source"      : "live",
        }
        alerts.appendleft(alert)

    return jsonify({"status": "ok", "id": alert_id, "mode": "live"}), 201


@app.route("/api/simulate_attack", methods=["POST"])
def api_simulate_attack():
    """Trigger an on-demand simulated attack alert for testing and interactive demo."""
    req = request.get_json(silent=True) or {}
    attack_type = str(req.get("attack_type", "dos")).lower()
    if attack_type not in ATTACK_DESCRIPTIONS:
        attack_type = "dos"

    with data_lock:
        alert = make_alert(attack_type=attack_type)
        alert["source"] = "manual_injection"
        alerts.appendleft(alert)
        stats["total"] += 1
        stats[attack_type] = stats.get(attack_type, 0) + 1
        stats["live_count"] = stats.get("live_count", 0) + 1

    return jsonify({"status": "ok", "alert": alert}), 201


@app.route("/api/model_info", methods=["GET"])
def api_model_info():
    """Return model architecture, parameters, and feature importance data."""
    return jsonify({
        "models": [
            {
                "name"        : "Random Forest Classifier",
                "role"        : "Primary Real-Time Detector",
                "trees"       : 100,
                "max_depth"   : 20,
                "accuracy"    : "99.82%",
                "status"      : "ACTIVE",
                "latency_ms"  : 1.2,
            },
            {
                "name"        : "XGBoost Classifier",
                "role"        : "Secondary Validation Engine",
                "estimators"  : 200,
                "max_depth"   : 8,
                "learning_rate": 0.1,
                "accuracy"    : "99.74%",
                "status"      : "ACTIVE",
                "latency_ms"  : 1.8,
            }
        ],
        "dataset": {
            "name"          : "NSL-KDD Intrusion Benchmark",
            "features_count": 122,
            "train_samples" : 125973,
            "test_samples"  : 22544,
            "classes"       : ["Normal", "DoS", "Probe", "R2L", "U2R"]
        },
        "top_features": [
            {"name": "serror_rate", "importance": 0.185, "desc": "SYN error percentage across flow"},
            {"name": "dst_host_serror_rate", "importance": 0.162, "desc": "Host-level SYN error rate"},
            {"name": "same_srv_rate", "importance": 0.124, "desc": "Same-service connection ratio"},
            {"name": "dst_host_srv_serror_rate", "importance": 0.098, "desc": "Destination host service error"},
            {"name": "src_bytes", "importance": 0.086, "desc": "Total payload bytes sent by source"},
            {"name": "count", "importance": 0.075, "desc": "Number of connections to same host"},
            {"name": "dst_host_same_srv_rate", "importance": 0.058, "desc": "Host same-service consistency"}
        ]
    })


@app.route("/api/mode", methods=["GET", "POST"])
def api_mode():
    """Get current operating mode or manually set to 'live' or 'simulation'."""
    global DATA_SOURCE
    if request.method == "POST":
        req = request.get_json(silent=True) or {}
        new_mode = req.get("mode")
        if new_mode in ("live", "simulation"):
            DATA_SOURCE = new_mode
            return jsonify({"status": "ok", "mode": DATA_SOURCE})
        return jsonify({"error": "Invalid mode. Use 'live' or 'simulation'"}), 400

    return jsonify({
        "mode"        : DATA_SOURCE,
        "total_alerts": len(alerts),
        "live_count"  : stats.get("live_count", 0),
    })


@app.route("/api/reset", methods=["POST"])
def api_reset():
    """Reset in-memory counters and alert deque."""
    with data_lock:
        alerts.clear()
        stats["total"] = 0
        stats["live_count"] = 0
        for k in ["dos", "probe", "r2l", "u2r", "normal"]:
            stats[k] = 0
    return jsonify({"status": "reset_complete"})


# ── Sniffer Process Management ──────────────────────────────────
sniffer_process = None
sniffer_lock = threading.Lock()
sniffer_info = {
    "running"   : False,
    "interface" : None,
    "started_at": None,
    "pid"       : None,
    "mode"      : None,
    "error"     : None,
}


@app.route("/api/interfaces", methods=["GET"])
def api_interfaces():
    """Return available host network interfaces plus the synthetic simulator."""
    ifaces = [
        {
            "id"         : "simulation",
            "name"       : "Synthetic ML Simulator",
            "ip"         : "127.0.0.1",
            "desc"       : "Simulated traffic stream through the real ML model (No root needed)",
            "is_default" : False,
        }
    ]

    try:
        from scapy.all import conf
        for name, iface in conf.ifaces.items():
            ip = str(getattr(iface, "ip", "") or "")
            desc = str(getattr(iface, "description", "") or getattr(iface, "name", "") or name)
            friendly_name = str(getattr(iface, "name", "") or name)
            is_active_ip = bool(ip and not ip.startswith("169.254.") and ip != "127.0.0.1")
            ifaces.append({
                "id"         : friendly_name,
                "name"       : friendly_name,
                "ip"         : ip or "No IPv4",
                "desc"       : desc,
                "is_default" : is_active_ip,
            })
    except Exception:
        pass

    return jsonify(ifaces)


@app.route("/api/sniffer/status", methods=["GET"])
def api_sniffer_status():
    """Return current status of the background sniffer process."""
    global sniffer_process, sniffer_info
    with sniffer_lock:
        if sniffer_process:
            is_alive = (sniffer_process.poll() is None)
            sniffer_info["running"] = is_alive
            if not is_alive:
                sniffer_process = None
        else:
            sniffer_info["running"] = False
        return jsonify(sniffer_info)


@app.route("/api/sniffer/start", methods=["POST"])
def api_sniffer_start():
    """Start sniffer.py as a managed background process with selected interface."""
    global sniffer_process, sniffer_info
    data = request.get_json(silent=True) or {}
    iface = str(data.get("interface", "")).strip() or None
    threshold = float(data.get("threshold", 0.60))

    with sniffer_lock:
        if sniffer_process and sniffer_process.poll() is None:
            return jsonify({
                "status" : "already_running",
                "sniffer": sniffer_info
            })

        cmd = [sys.executable, "sniffer.py", "--headless", "--threshold", str(threshold)]

        if iface == "simulation":
            cmd.extend(["--simulate", "--sim-iterations", "0"])
            mode_name = "simulation"
        else:
            if iface:
                cmd.extend(["--iface", iface])
            mode_name = "live"

        try:
            sniffer_process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            sniffer_info = {
                "running"   : True,
                "interface" : iface or "auto-detect",
                "mode"      : mode_name,
                "started_at": datetime.now().strftime("%H:%M:%S"),
                "pid"       : sniffer_process.pid,
                "error"     : None,
            }
            return jsonify({"status": "started", "sniffer": sniffer_info})
        except Exception as e:
            sniffer_info["running"] = False
            sniffer_info["error"] = str(e)
            return jsonify({"status": "error", "error": str(e)}), 500


@app.route("/api/sniffer/stop", methods=["POST"])
def api_sniffer_stop():
    """Stop the background sniffer process."""
    global sniffer_process, sniffer_info
    with sniffer_lock:
        if sniffer_process and sniffer_process.poll() is None:
            try:
                sniffer_process.terminate()
                try:
                    sniffer_process.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    sniffer_process.kill()
            except Exception:
                pass
        sniffer_process = None
        sniffer_info["running"] = False
        sniffer_info["stopped_at"] = datetime.now().strftime("%H:%M:%S")

    return jsonify({"status": "stopped", "sniffer": sniffer_info})


# ── Data Export Endpoints ───────────────────────────────────────
@app.route("/api/export/csv", methods=["GET"])
def api_export_csv():
    """Export all alerts as downloadable CSV."""
    import csv
    import io
    from flask import Response

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Timestamp", "Source IP", "Destination IP", "Port",
        "Protocol", "Service", "Flag", "Attack Type", "Severity",
        "Confidence", "Source"
    ])

    with data_lock:
        for a in alerts:
            writer.writerow([
                a.get("id"),
                a.get("timestamp"),
                a.get("src_ip"),
                a.get("dst_ip"),
                a.get("port"),
                a.get("protocol"),
                a.get("service"),
                a.get("flag"),
                a.get("attack_type"),
                a.get("severity"),
                f"{a.get('confidence', 0.0):.3f}",
                a.get("source"),
            ])

    filename = f"netguard_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@app.route("/api/export/json", methods=["GET"])
def api_export_json():
    """Export all alerts as downloadable JSON."""
    import json
    from flask import Response

    with data_lock:
        export_data = list(alerts)

    filename = f"netguard_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        json.dumps(export_data, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


def cleanup_sniffer():
    """Ensure background sniffer is terminated when Flask exits."""
    global sniffer_process
    if sniffer_process and sniffer_process.poll() is None:
        try:
            sniffer_process.terminate()
        except Exception:
            pass

import atexit
atexit.register(cleanup_sniffer)


if __name__ == "__main__":
    print("\n" + "=" * 50)
    print("  NetGuard IDS Dashboard Backend")
    print("  Running at -> http://127.0.0.1:5000")
    print("  API Ingest -> http://127.0.0.1:5000/api/ingest")
    print("=" * 50 + "\n")
    app.run(debug=True, use_reloader=False)
