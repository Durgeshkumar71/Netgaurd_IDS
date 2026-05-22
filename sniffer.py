"""
NetGuard IDS — Live Packet Sniffer
=====================================
Captures real network traffic, extracts features,
runs them through the trained ML model, and pushes
alerts to the Flask dashboard + desktop notifications.

Requirements:
    pip install scapy joblib numpy scikit-learn plyer

Windows users: Also install Npcap from https://npcap.com
Linux users:   Run with sudo  →  sudo python sniffer.py
macOS users:   Run with sudo  →  sudo python sniffer.py

Run AFTER training the model:
    python train_model.py   (first time only)
    python app.py           (in one terminal)
    python sniffer.py       (in another terminal)
"""

import os
import time
import threading
import warnings
import numpy as np
import joblib
import requests

warnings.filterwarnings("ignore")

# ── Check scapy ──────────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
    conf.verb = 0          # silence scapy output
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False
    print("[!] scapy not installed.")
    print("    Run: pip install scapy")
    raise SystemExit(1)

# ── Desktop notifications (optional) ─────────────────────────────
try:
    from plyer import notification
    NOTIFY_OK = True
except ImportError:
    NOTIFY_OK = False
    print("[!] plyer not installed — desktop popups disabled.")
    print("    Run: pip install plyer  to enable them.")

# ─────────────────────────────────────────────────────────────────
#  CONFIG  — change these if needed
# ─────────────────────────────────────────────────────────────────
DASHBOARD_URL  = "http://127.0.0.1:5000/api/ingest"   # Flask endpoint
MODEL_PATH     = "model/ids_model.pkl"
SCALER_PATH    = "model/scaler.pkl"
ENCODER_PATH   = "model/label_encoder.pkl"
FEATURES_PATH  = "model/feature_names.pkl"

ALERT_THRESHOLD  = 0.60    # min confidence to raise an alert
WINDOW_SECONDS   = 2       # aggregate packets into N-second windows
INTERFACE        = None    # None = auto-detect; or set e.g. "eth0" / "Wi-Fi"

# Only popup for these attack types
POPUP_TYPES = {"dos", "probe", "r2l", "u2r"}

# ─────────────────────────────────────────────────────────────────
#  LOAD MODEL ARTIFACTS
# ─────────────────────────────────────────────────────────────────
def load_model():
    for path in [MODEL_PATH, SCALER_PATH, ENCODER_PATH, FEATURES_PATH]:
        if not os.path.exists(path):
            print(f"\n[ERROR] File not found: {path}")
            print("  Run  python train_model.py  first to generate model files.")
            raise SystemExit(1)

    model         = joblib.load(MODEL_PATH)
    scaler        = joblib.load(SCALER_PATH)
    label_encoder = joblib.load(ENCODER_PATH)
    feature_names = joblib.load(FEATURES_PATH)

    print(f"[+] Model loaded   : {MODEL_PATH}")
    print(f"[+] Classes        : {list(label_encoder.classes_)}")
    print(f"[+] Feature count  : {len(feature_names)}")
    return model, scaler, label_encoder, feature_names


# ─────────────────────────────────────────────────────────────────
#  FLOW TRACKER
#  Groups raw packets into per-flow statistics matching
#  the NSL-KDD feature set so the model can classify them.
# ─────────────────────────────────────────────────────────────────
class FlowTracker:
    """
    Maintains a sliding window of packets and computes
    connection-level features when a window closes.
    """

    def __init__(self, window=WINDOW_SECONDS):
        self.window   = window
        self.packets  = []         # raw packet metadata
        self.lock     = threading.Lock()

    def add(self, pkt_meta: dict):
        with self.lock:
            self.packets.append(pkt_meta)

    def flush(self) -> list:
        """Return all packets collected so far and reset."""
        with self.lock:
            data = list(self.packets)
            self.packets.clear()
        return data

    # ── Feature extraction ─────────────────────────────────────
    def extract_features(self, pkts: list, feature_names: list) -> np.ndarray:
        """
        Build one feature vector per *flow group* (same src_ip→dst_ip:port).
        Returns shape (n_flows, n_features).
        """
        if not pkts:
            return np.empty((0, len(feature_names)))

        # Group by (src, dst, dport, proto)
        flows: dict = {}
        for p in pkts:
            key = (p["src"], p["dst"], p["dport"], p["proto"])
            flows.setdefault(key, []).append(p)

        vectors = []
        for (src, dst, dport, proto), flow_pkts in flows.items():
            vec = self._flow_to_vector(flow_pkts, proto, dport, feature_names)
            vectors.append(vec)

        return np.array(vectors, dtype=np.float32)

    def _flow_to_vector(self, pkts, proto, dport, feature_names):
        """Map a list of packets to a NSL-KDD-style feature vector."""

        n        = len(pkts)
        duration = pkts[-1]["ts"] - pkts[0]["ts"] if n > 1 else 0
        src_b    = sum(p.get("size", 0) for p in pkts)
        dst_b    = 0   # we only see outbound in most setups

        syn_count  = sum(1 for p in pkts if p.get("flags") == "S")
        rst_count  = sum(1 for p in pkts if p.get("flags") == "R")
        rej_count  = sum(1 for p in pkts if p.get("flags") == "RE")
        serror_r   = syn_count / n if n else 0
        rerror_r   = rst_count / n if n else 0

        # One-hot protocol
        proto_tcp  = 1.0 if proto == "tcp"  else 0.0
        proto_udp  = 1.0 if proto == "udp"  else 0.0
        proto_icmp = 1.0 if proto == "icmp" else 0.0

        # One-hot service (port-based heuristic)
        PORT_SVC = {
            80:"http", 443:"http", 21:"ftp", 22:"ssh",
            25:"smtp", 53:"dns", 23:"telnet", 110:"pop3", 6667:"irc"
        }
        svc = PORT_SVC.get(dport, "other")

        # One-hot flag
        flag_val = pkts[0].get("flags", "SF") if pkts else "SF"

        # Build the base dict — zeros for everything
        feat = {name: 0.0 for name in feature_names}

        # Fill known fields
        updates = {
            "duration"         : float(duration),
            "src_bytes"        : float(src_b),
            "dst_bytes"        : float(dst_b),
            "land"             : 1.0 if pkts[0].get("src") == pkts[0].get("dst") else 0.0,
            "wrong_fragment"   : 0.0,
            "urgent"           : 0.0,
            "count"            : float(n),
            "srv_count"        : float(n),
            "serror_rate"      : serror_r,
            "srv_serror_rate"  : serror_r,
            "rerror_rate"      : rerror_r,
            "srv_rerror_rate"  : rerror_r,
            "same_srv_rate"    : 1.0,
            "diff_srv_rate"    : 0.0,
            "dst_host_count"   : float(min(n * 3, 255)),
            "dst_host_srv_count": float(min(n * 2, 255)),
            "dst_host_serror_rate": serror_r,
            "dst_host_rerror_rate": rerror_r,
        }

        # One-hot protocol columns
        for col in [f"protocol_type_{p}" for p in ["tcp","udp","icmp"]]:
            if col in feat:
                feat[col] = 0.0
        if f"protocol_type_{proto}" in feat:
            feat[f"protocol_type_{proto}"] = 1.0

        # One-hot service
        svc_col = f"service_{svc}"
        if svc_col in feat:
            feat[svc_col] = 1.0

        # One-hot flag
        flag_col = f"flag_{flag_val}"
        if flag_col in feat:
            feat[flag_col] = 1.0

        feat.update({k: v for k, v in updates.items() if k in feat})

        return [feat[name] for name in feature_names]


# ─────────────────────────────────────────────────────────────────
#  PACKET CALLBACK  (called by scapy for every captured packet)
# ─────────────────────────────────────────────────────────────────
tracker = FlowTracker()

def packet_callback(pkt):
    """Extract basic metadata and hand off to the flow tracker."""
    if not pkt.haslayer(IP):
        return

    meta = {
        "ts"    : time.time(),
        "src"   : pkt[IP].src,
        "dst"   : pkt[IP].dst,
        "size"  : len(pkt),
        "proto" : "tcp",
        "sport" : 0,
        "dport" : 0,
        "flags" : "SF",
    }

    if pkt.haslayer(TCP):
        meta["proto"] = "tcp"
        meta["sport"] = pkt[TCP].sport
        meta["dport"] = pkt[TCP].dport
        # Decode TCP flags
        f = pkt[TCP].flags
        if   f & 0x04: meta["flags"] = "R"
        elif f & 0x01: meta["flags"] = "F"
        elif f & 0x02: meta["flags"] = "S"
        else:          meta["flags"] = "SF"

    elif pkt.haslayer(UDP):
        meta["proto"] = "udp"
        meta["sport"] = pkt[UDP].sport
        meta["dport"] = pkt[UDP].dport
        meta["flags"] = "SF"

    elif pkt.haslayer(ICMP):
        meta["proto"] = "icmp"
        meta["flags"] = "SF"

    tracker.add(meta)


# ─────────────────────────────────────────────────────────────────
#  INFERENCE LOOP  (runs in a background thread)
# ─────────────────────────────────────────────────────────────────
def inference_loop(model, scaler, label_encoder, feature_names):
    """
    Every WINDOW_SECONDS: flush the packet buffer,
    extract features, classify, and send alerts.
    """
    print(f"[*] Inference loop started  (window = {WINDOW_SECONDS}s)\n")

    while True:
        time.sleep(WINDOW_SECONDS)

        pkts = tracker.flush()
        if not pkts:
            continue

        print(f"[~] {len(pkts)} packets in window — extracting features ...")

        X_raw = tracker.extract_features(pkts, feature_names)
        if X_raw.shape[0] == 0:
            continue

        X = scaler.transform(X_raw)

        preds      = model.predict(X)
        probs      = model.predict_proba(X)
        labels     = label_encoder.inverse_transform(preds)

        for i, (label, prob_row) in enumerate(zip(labels, probs)):
            confidence = float(prob_row[preds[i]])

            if confidence < ALERT_THRESHOLD:
                continue   # too uncertain — skip

            # Build alert payload
            pkt_sample = pkts[i] if i < len(pkts) else pkts[-1]
            alert = {
                "src_ip"      : pkt_sample["src"],
                "dst_ip"      : pkt_sample["dst"],
                "port"        : pkt_sample["dport"],
                "protocol"    : pkt_sample["proto"].upper(),
                "service"     : "unknown",
                "flag"        : pkt_sample["flags"],
                "attack_type" : label,
                "confidence"  : round(confidence, 3),
            }

            # Print to terminal
            icon = "🔴" if label != "normal" else "🟢"
            print(f"  {icon}  {label.upper():10s}  "
                  f"{pkt_sample['src']:>15s} → {pkt_sample['dst']:<15s}  "
                  f"conf={confidence:.0%}")

            # Send to Flask dashboard
            push_to_dashboard(alert)

            # Desktop notification for real threats
            if label in POPUP_TYPES:
                send_desktop_alert(label, pkt_sample["src"], confidence)


def push_to_dashboard(alert: dict):
    """POST alert JSON to the Flask /api/ingest endpoint."""
    try:
        requests.post(DASHBOARD_URL, json=alert, timeout=1)
    except requests.exceptions.ConnectionError:
        pass   # dashboard not running — that's okay, just skip


def send_desktop_alert(attack_type: str, src_ip: str, confidence: float):
    """Show OS-level notification popup."""
    if not NOTIFY_OK:
        return

    TITLES = {
        "dos"  : "⚠ DoS Attack Detected!",
        "probe": "⚠ Network Scan Detected!",
        "r2l"  : "⚠ Remote Intrusion Attempt!",
        "u2r"  : "⚠ Privilege Escalation!",
    }
    title = TITLES.get(attack_type, "⚠ Suspicious Activity!")
    msg   = (f"Source  : {src_ip}\n"
             f"Type    : {attack_type.upper()}\n"
             f"Confidence: {confidence:.0%}")
    try:
        notification.notify(
            title       = title,
            message     = msg,
            app_name    = "NetGuard IDS",
            timeout     = 8,
        )
    except Exception:
        pass   # notification failed silently (common on headless systems)


# ─────────────────────────────────────────────────────────────────
#  ADD /api/ingest ROUTE  (monkey-patch app.py's alerts deque)
# ─────────────────────────────────────────────────────────────────
INGEST_PATCH = '''
# ── Add this route to app.py ──────────────────────────────────
# This lets sniffer.py push real ML results to the dashboard.
# Paste it into app.py just before  if __name__ == "__main__":

from flask import request as flask_request

@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """Receive an alert from sniffer.py and store it."""
    data = flask_request.get_json(silent=True)
    if not data:
        return jsonify({"error": "no data"}), 400

    from datetime import datetime
    ATTACK_DESCRIPTIONS = {
        "dos":"Denial of Service","probe":"Network Probe / Scan",
        "r2l":"Remote to Local","u2r":"User to Root","normal":"Normal Traffic",
    }
    ATTACK_COLORS = {
        "dos":"red","probe":"amber","r2l":"orange","u2r":"purple","normal":"green",
    }
    attack_type = data.get("attack_type","normal")
    alert = {
        "id"          : stats["total"] + 1,
        "timestamp"   : datetime.now().strftime("%H:%M:%S"),
        "src_ip"      : data.get("src_ip","0.0.0.0"),
        "dst_ip"      : data.get("dst_ip","0.0.0.0"),
        "port"        : data.get("port", 0),
        "protocol"    : data.get("protocol","TCP"),
        "service"     : data.get("service","unknown"),
        "flag"        : data.get("flag","SF"),
        "attack_type" : attack_type,
        "label"       : ATTACK_DESCRIPTIONS.get(attack_type,"Unknown"),
        "confidence"  : data.get("confidence", 0.0),
        "severity"    : "high" if attack_type != "normal" else "info",
        "color"       : ATTACK_COLORS.get(attack_type,"green"),
    }
    alerts.appendleft(alert)
    stats["total"] += 1
    stats[attack_type] = stats.get(attack_type, 0) + 1
    return jsonify({"status":"ok"})
# ─────────────────────────────────────────────────────────────────
'''


# ─────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":

    print("=" * 55)
    print("  NetGuard IDS — Live Packet Sniffer")
    print("=" * 55)

    # Load ML model
    model, scaler, label_encoder, feature_names = load_model()

    # Print the ingest patch reminder once
    print("\n[!] Make sure app.py has the /api/ingest route.")
    print("    If not, add the snippet printed below to app.py:\n")
    print(INGEST_PATCH)
    input("    Press Enter to start sniffing ...")

    # Start inference thread
    inf_thread = threading.Thread(
        target=inference_loop,
        args=(model, scaler, label_encoder, feature_names),
        daemon=True,
    )
    inf_thread.start()

    # Start packet capture (blocking)
    print(f"\n[*] Starting packet capture on interface: "
          f"{INTERFACE or 'auto'}")
    print("[*] Press  Ctrl+C  to stop.\n")

    try:
        sniff(
            iface   = INTERFACE,
            prn     = packet_callback,
            store   = False,      # don't keep packets in RAM
            filter  = "ip",       # only IP packets
        )
    except KeyboardInterrupt:
        print("\n\n[*] Capture stopped.")
        print(f"[+] Total packets captured: "
              f"{sum(len(tracker.packets) for _ in [tracker])}")
    except PermissionError:
        print("\n[ERROR] Permission denied.")
        print("  Linux/macOS: run with  sudo python sniffer.py")
        print("  Windows    : run VS Code / terminal as Administrator")
    except Exception as e:
        print(f"\n[ERROR] {e}")
