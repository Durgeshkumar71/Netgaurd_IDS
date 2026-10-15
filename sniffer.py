"""
NetGuard IDS — Live Packet Sniffer & ML Classifier
====================================================
Captures real network traffic, aggregates packets into flows,
extracts NSL-KDD compatible features, runs inference through
the trained ML model, and pushes live alerts to:
  1. The Flask SOC Dashboard (/api/ingest)
  2. The Desktop Notification engine (notifier.py)

Requirements:
    pip install scapy joblib numpy scikit-learn requests

Windows: Install Npcap from https://npcap.com (Run as Administrator)
Linux/macOS: Run with sudo -> sudo python sniffer.py

CLI Usage:
    python sniffer.py                          # interactive default
    python sniffer.py --headless               # run immediately
    python sniffer.py --threshold 0.70         # higher confidence filter
    python sniffer.py --simulate               # offline packet generation & ML test
"""

import os
import sys
import time
import argparse
import threading
import warnings
import numpy as np
import joblib
import requests

# ── Force UTF-8 safe output for Windows console ──────────────────
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

warnings.filterwarnings("ignore")

# ── Import notification engine ───────────────────────────────────
try:
    from notifier import alert_popup, notify_startup, notify_shutdown
    NOTIFIER_AVAILABLE = True
except ImportError:
    NOTIFIER_AVAILABLE = False
    def alert_popup(*args, **kwargs): pass
    def notify_startup(): pass
    def notify_shutdown(*args, **kwargs): pass

# ── Check scapy ──────────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
    conf.verb = 0          # silence scapy output
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

# ─────────────────────────────────────────────────────────────────
#  DEFAULTS
# ─────────────────────────────────────────────────────────────────
DEFAULT_DASHBOARD_URL = "http://127.0.0.1:5000/api/ingest"
DEFAULT_MODEL_PATH    = "model/ids_model.pkl"
DEFAULT_SCALER_PATH   = "model/scaler.pkl"
DEFAULT_ENCODER_PATH  = "model/label_encoder.pkl"
DEFAULT_FEATURES_PATH = "model/feature_names.pkl"

DEFAULT_ALERT_THRESHOLD = 0.60
DEFAULT_WINDOW_SECONDS  = 2.0
POPUP_TYPES = {"dos", "probe", "r2l", "u2r"}


# ─────────────────────────────────────────────────────────────────
#  LOAD MODEL ARTIFACTS
# ─────────────────────────────────────────────────────────────────
def load_model(model_path=DEFAULT_MODEL_PATH,
               scaler_path=DEFAULT_SCALER_PATH,
               encoder_path=DEFAULT_ENCODER_PATH,
               features_path=DEFAULT_FEATURES_PATH):
    """Load serialized ML model, scaler, label encoder, and feature names."""
    for path in [model_path, scaler_path, encoder_path, features_path]:
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"Model artifact not found: {path}. Run 'python train_model.py' first."
            )

    model         = joblib.load(model_path)
    scaler        = joblib.load(scaler_path)
    label_encoder = joblib.load(encoder_path)
    feature_names = joblib.load(features_path)

    print(f"[+] Model loaded      : {model_path}")
    print(f"[+] Classes           : {list(label_encoder.classes_)}")
    print(f"[+] Feature count     : {len(feature_names)}")
    return model, scaler, label_encoder, feature_names


# ─────────────────────────────────────────────────────────────────
#  FLOW TRACKER
# ─────────────────────────────────────────────────────────────────
MAX_TRACKER_BUFFER = 50000

class FlowTracker:
    """
    Maintains a sliding buffer of packet metadata and calculates
    NSL-KDD compatible flow features when flushed.
    Includes bounded buffer protection to prevent memory exhaustion (DoS).
    """

    def __init__(self, window=DEFAULT_WINDOW_SECONDS):
        self.window   = window
        self.packets  = []
        self.lock     = threading.Lock()
        self.total_captured = 0

    def add(self, pkt_meta: dict):
        with self.lock:
            # Prevent unbounded memory growth under packet flood conditions
            if len(self.packets) >= MAX_TRACKER_BUFFER:
                # Discard oldest 10%
                drop_count = max(1, len(self.packets) // 10)
                del self.packets[:drop_count]
            self.packets.append(pkt_meta)
            self.total_captured += 1

    def flush(self) -> list:
        """Return all packets collected in the current window and clear buffer."""
        with self.lock:
            data = list(self.packets)
            self.packets.clear()
        return data

    def extract_features(self, pkts: list, feature_names: list) -> tuple:
        """
        Build feature vectors for all flows in the packet window.
        Returns (np.ndarray of shape (n_flows, n_features), list of flow_meta dicts).
        """
        if not pkts:
            return np.empty((0, len(feature_names)), dtype=np.float32), []

        # Group by (src, dst, dport, proto)
        flows = {}
        for p in pkts:
            key = (p["src"], p["dst"], p["dport"], p["proto"])
            flows.setdefault(key, []).append(p)

        vectors = []
        flow_samples = []
        for (src, dst, dport, proto), flow_pkts in flows.items():
            vec = self._flow_to_vector(flow_pkts, proto, dport, feature_names)
            vectors.append(vec)
            # Pick representative packet sample
            sample_pkt = flow_pkts[0]
            flow_samples.append({
                "src_ip"  : src,
                "dst_ip"  : dst,
                "port"    : dport,
                "protocol": proto.upper(),
                "flag"    : sample_pkt.get("flags", "SF"),
                "count"   : len(flow_pkts),
            })

        return np.array(vectors, dtype=np.float32), flow_samples

    def _flow_to_vector(self, pkts, proto, dport, feature_names):
        """Map a list of packets in a flow to an NSL-KDD feature vector."""
        n = len(pkts)
        duration = pkts[-1]["ts"] - pkts[0]["ts"] if n > 1 else 0.0
        src_b = sum(p.get("size", 0) for p in pkts)
        dst_b = 0.0

        syn_count = sum(1 for p in pkts if p.get("flags") == "S")
        rst_count = sum(1 for p in pkts if p.get("flags") == "R")
        rej_count = sum(1 for p in pkts if p.get("flags") == "RE")
        serror_r  = syn_count / n if n else 0.0
        rerror_r  = rst_count / n if n else 0.0

        PORT_SVC = {
            80:"http", 443:"http", 21:"ftp", 22:"ssh",
            25:"smtp", 53:"dns", 23:"telnet", 110:"pop3", 6667:"irc"
        }
        svc = PORT_SVC.get(dport, "other")
        flag_val = pkts[0].get("flags", "SF") if pkts else "SF"

        feat = {name: 0.0 for name in feature_names}
        updates = {
            "duration"            : float(duration),
            "src_bytes"           : float(src_b),
            "dst_bytes"           : float(dst_b),
            "land"                : 1.0 if pkts[0].get("src") == pkts[0].get("dst") else 0.0,
            "wrong_fragment"      : 0.0,
            "urgent"              : 0.0,
            "count"               : float(n),
            "srv_count"           : float(n),
            "serror_rate"         : serror_r,
            "srv_serror_rate"     : serror_r,
            "rerror_rate"         : rerror_r,
            "srv_rerror_rate"     : rerror_r,
            "same_srv_rate"       : 1.0,
            "diff_srv_rate"       : 0.0,
            "dst_host_count"      : float(min(n * 3, 255)),
            "dst_host_srv_count"  : float(min(n * 2, 255)),
            "dst_host_serror_rate": serror_r,
            "dst_host_rerror_rate": rerror_r,
        }

        # One-hot protocol
        if f"protocol_type_{proto.lower()}" in feat:
            feat[f"protocol_type_{proto.lower()}"] = 1.0

        # One-hot service
        if f"service_{svc}" in feat:
            feat[f"service_{svc}"] = 1.0

        # One-hot flag
        if f"flag_{flag_val}" in feat:
            feat[f"flag_{flag_val}"] = 1.0

        feat.update({k: v for k, v in updates.items() if k in feat})
        return [feat[name] for name in feature_names]


# ─────────────────────────────────────────────────────────────────
#  PACKET CALLBACK
# ─────────────────────────────────────────────────────────────────
tracker = FlowTracker()

def packet_callback(pkt):
    """Extract Layer-3/4 packet metadata and hand off to tracker."""
    try:
        if not pkt.haslayer(IP):
            return

        meta = {
            "ts"   : time.time(),
            "src"  : str(pkt[IP].src),
            "dst"  : str(pkt[IP].dst),
            "size" : len(pkt),
            "proto": "tcp",
            "sport": 0,
            "dport": 0,
            "flags": "SF",
        }

        if pkt.haslayer(TCP):
            meta["proto"] = "tcp"
            try:
                meta["sport"] = int(pkt[TCP].sport)
                meta["dport"] = int(pkt[TCP].dport)
            except Exception:
                pass

            try:
                f = int(pkt[TCP].flags)
                if f & 0x04:   meta["flags"] = "R"
                elif f & 0x01: meta["flags"] = "F"
                elif f & 0x02: meta["flags"] = "S"
                else:          meta["flags"] = "SF"
            except Exception:
                meta["flags"] = "SF"

        elif pkt.haslayer(UDP):
            meta["proto"] = "udp"
            try:
                meta["sport"] = int(pkt[UDP].sport)
                meta["dport"] = int(pkt[UDP].dport)
            except Exception:
                pass
            meta["flags"] = "SF"

        elif pkt.haslayer(ICMP):
            meta["proto"] = "icmp"
            meta["flags"] = "SF"

        tracker.add(meta)
    except Exception:
        # Never let an unhandled packet structure crash the sniffer loop
        pass


# ─────────────────────────────────────────────────────────────────
#  INFERENCE LOOP
# ─────────────────────────────────────────────────────────────────
def inference_loop(model, scaler, label_encoder, feature_names,
                   window=DEFAULT_WINDOW_SECONDS,
                   threshold=DEFAULT_ALERT_THRESHOLD,
                   dashboard_url=DEFAULT_DASHBOARD_URL,
                   flow_tracker=None):
    """
    Periodically flushes packet buffer, runs ML inference, and dispatches alerts.
    """
    tk = flow_tracker or tracker
    print(f"[*] Inference loop active  (window = {window}s, threshold = {threshold:.0%})\n")

    threat_count = 0
    while True:
        time.sleep(window)
        pkts = tk.flush()
        if not pkts:
            continue

        X_raw, flow_samples = tk.extract_features(pkts, feature_names)
        if X_raw.shape[0] == 0:
            continue

        try:
            X = scaler.transform(X_raw)
            preds  = model.predict(X)
            probs  = model.predict_proba(X)
            labels = label_encoder.inverse_transform(preds)
        except Exception as e:
            print(f"[!] Inference calculation error: {e}")
            continue

        for i, (label, prob_row) in enumerate(zip(labels, probs)):
            confidence = float(prob_row[preds[i]])
            sample = flow_samples[i]

            # Terminal log
            is_threat = (label != "normal")
            icon = "[!]" if is_threat else "[ok]"
            try:
                display_icon = "🔴" if is_threat else "🟢"
                print(f"  {display_icon}  {label.upper():10s}  "
                      f"{sample['src_ip']:>15s} -> {sample['dst_ip']:<15s}  "
                      f"conf={confidence:.0%}")
            except UnicodeEncodeError:
                print(f"  {icon}  {label.upper():10s}  "
                      f"{sample['src_ip']:>15s} -> {sample['dst_ip']:<15s}  "
                      f"conf={confidence:.0%}")

            # Filter by confidence threshold
            if confidence < threshold:
                continue

            alert_payload = {
                "src_ip"     : sample["src_ip"],
                "dst_ip"     : sample["dst_ip"],
                "port"       : sample["port"],
                "protocol"   : sample["protocol"],
                "service"    : "unknown",
                "flag"       : sample["flag"],
                "attack_type": label,
                "confidence" : round(confidence, 3),
            }

            # 1. Post to Flask dashboard
            if dashboard_url:
                push_to_dashboard(alert_payload, dashboard_url)

            # 2. Desktop notification via notifier.py
            if label in POPUP_TYPES:
                threat_count += 1
                alert_popup(label, sample["src_ip"], confidence, sample["port"])


_ingest_session = requests.Session()

def push_to_dashboard(alert: dict, dashboard_url: str):
    """POST alert JSON payload to Flask dashboard /api/ingest using pooled HTTP session."""
    try:
        _ingest_session.post(dashboard_url, json=alert, timeout=1.5)
    except Exception:
        # Dashboard not running or unreachable — continue sniffing smoothly
        pass


# ─────────────────────────────────────────────────────────────────
#  SIMULATION WORKER (For testing/demoing without root/scapy)
# ─────────────────────────────────────────────────────────────────
def run_simulation(model, scaler, label_encoder, feature_names,
                   window=2.0, threshold=0.60, dashboard_url=DEFAULT_DASHBOARD_URL,
                   iterations=0):
    """Feed synthetic network flows into FlowTracker and verify ML predictions."""
    import random
    mode_desc = f"{iterations} test windows" if iterations > 0 else "continuous mode"
    print(f"[*] Running simulation mode ({mode_desc}) ...\n")

    test_ips = ["192.168.1.10", "192.168.1.55", "10.0.0.105", "172.16.4.22"]
    victim_ip = "192.168.1.1"

    it = 1
    while True:
        if iterations > 0 and it > iterations:
            break
        # Generate 15-30 simulated packets
        pkt_count = random.randint(15, 30)
        # Randomly inject a flood or scan
        is_attack_window = (it % 2 == 0)
        src = random.choice(test_ips)
        port = 80 if is_attack_window else random.choice([80, 443, 22, 53])
        flags = "S" if is_attack_window else "SF"

        for _ in range(pkt_count):
            tracker.add({
                "ts"   : time.time(),
                "src"  : src,
                "dst"  : victim_ip,
                "size" : random.randint(40, 1500),
                "proto": "tcp",
                "sport": random.randint(1024, 65535),
                "dport": port,
                "flags": flags,
            })

        pkts = tracker.flush()
        X_raw, samples = tracker.extract_features(pkts, feature_names)
        if len(samples) > 0:
            X = scaler.transform(X_raw)
            preds = model.predict(X)
            probs = model.predict_proba(X)
            labels = label_encoder.inverse_transform(preds)

            for i, (label, prob_row) in enumerate(zip(labels, probs)):
                conf = float(prob_row[preds[i]])
                s = samples[i]
                print(f"  [Window {it}] ML Result: {label.upper()} "
                      f"({conf:.1%}) from {s['src_ip']}:{s['port']}")

                alert_payload = {
                    "src_ip"     : s["src_ip"],
                    "dst_ip"     : s["dst_ip"],
                    "port"       : s["port"],
                    "protocol"   : s["protocol"],
                    "service"    : "http" if s["port"] in (80, 443) else "other",
                    "flag"       : s["flag"],
                    "attack_type": label,
                    "confidence" : round(conf, 3),
                }
                if dashboard_url:
                    push_to_dashboard(alert_payload, dashboard_url)
                if label in POPUP_TYPES:
                    alert_popup(label, s["src_ip"], conf, s["port"])

        it += 1
        time.sleep(1.0)

    print("\n[+] Simulation run completed successfully.")


# ─────────────────────────────────────────────────────────────────
#  MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="NetGuard IDS — Real-Time Live Packet Sniffer & ML Classifier"
    )
    parser.add_argument("--iface", type=str, default=None,
                        help="Network interface to sniff (e.g. 'eth0', 'Wi-Fi')")
    parser.add_argument("--threshold", type=float, default=DEFAULT_ALERT_THRESHOLD,
                        help=f"Confidence threshold for alerts (default: {DEFAULT_ALERT_THRESHOLD})")
    parser.add_argument("--window", type=float, default=DEFAULT_WINDOW_SECONDS,
                        help=f"Flow aggregation window in seconds (default: {DEFAULT_WINDOW_SECONDS})")
    parser.add_argument("--dashboard", type=str, default=DEFAULT_DASHBOARD_URL,
                        help=f"Dashboard ingest endpoint URL (default: {DEFAULT_DASHBOARD_URL})")
    parser.add_argument("--no-dashboard", action="store_true",
                        help="Disable pushing alerts to dashboard")
    parser.add_argument("--headless", "--no-prompt", dest="headless", action="store_true",
                        help="Run immediately without interactive Enter prompt")
    parser.add_argument("--simulate", action="store_true",
                        help="Run offline packet stream simulation through ML pipeline")
    parser.add_argument("--sim-iterations", type=int, default=0,
                        help="Number of simulation iterations (0 = continuous until stopped)")

    args = parser.parse_args()

    print("=" * 60)
    print("  NetGuard IDS — Live Packet Sniffer & ML Classifier")
    print("=" * 60)

    # 1. Load ML Model
    try:
        model, scaler, label_encoder, feature_names = load_model()
    except FileNotFoundError as e:
        print(f"\n[ERROR] {e}")
        sys.exit(1)

    dashboard_target = None if args.no_dashboard else args.dashboard

    # 2. Check for simulation mode
    if args.simulate:
        run_simulation(
            model, scaler, label_encoder, feature_names,
            window=args.window, threshold=args.threshold,
            dashboard_url=dashboard_target,
            iterations=args.sim_iterations
        )
        return

    # 3. Check Scapy availability
    if not SCAPY_OK:
        print("\n[ERROR] Scapy is not available. Install with: pip install scapy")
        sys.exit(1)

    if not args.headless:
        print(f"\n[*] Target Dashboard : {dashboard_target or 'Disabled'}")
        print(f"[*] Alert Threshold  : {args.threshold:.0%}")
        print(f"[*] Time Window      : {args.window}s")
        input("    Press Enter to start sniffing (or Ctrl+C to exit) ... ")

    # 4. Notify startup
    notify_startup()

    # 5. Start background inference loop
    inf_thread = threading.Thread(
        target=inference_loop,
        args=(model, scaler, label_encoder, feature_names),
        kwargs={
            "window"       : args.window,
            "threshold"    : args.threshold,
            "dashboard_url": dashboard_target,
        },
        daemon=True,
    )
    inf_thread.start()

    # 6. Start packet sniffing
    print(f"\n[*] Starting packet capture on interface: {args.iface or 'auto-detect'}")
    print("[*] Press Ctrl+C to stop capture.\n")

    try:
        sniff(
            iface  = args.iface,
            prn    = packet_callback,
            store  = False,
            filter = "ip",
        )
    except KeyboardInterrupt:
        print("\n\n[*] Sniffing stopped by user.")
    except PermissionError:
        print("\n[ERROR] Permission denied.")
        print("  Windows: Run terminal / IDE as Administrator and ensure Npcap is installed.")
        print("  Linux/macOS: Run with sudo python sniffer.py")
    except Exception as e:
        print(f"\n[ERROR] Capture failed: {e}")
    finally:
        total = tracker.total_captured
        notify_shutdown(total_packets=total, total_threats=0)
        print(f"[+] Total packets captured: {total}")


if __name__ == "__main__":
    main()
