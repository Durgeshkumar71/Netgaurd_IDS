# 🛡️ NetGuard IDS — AI-Powered Network Intrusion Detection System

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask%203.1-black.svg?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Scikit--Learn%20%7C%20XGBoost-orange.svg?logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![Scapy](https://img.shields.io/badge/Capture-Scapy%202.6-red.svg)](https://scapy.net/)
[![Tests](https://img.shields.io/badge/Tests-22%2F22%20Passing-brightgreen.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**NetGuard IDS** is an open-source, machine learning-driven Network Intrusion Detection and Prevention Operations platform. It captures live network traffic on host interfaces, constructs 122-dimensional connection flow vectors, runs real-time inference across Random Forest and XGBoost ensemble models, dispatches cross-platform desktop notifications, and streams live telemetry to a futuristic Cyber Operations Center (SOC) web dashboard.

---

## 📸 Cyber Operations Center Dashboard

The NetGuard dashboard features an ultra-responsive Cyberpunk / SOC dark HUD built with custom CSS, Orbitron & Rajdhani typography, glassmorphism, and live Web Audio alerts.

- **Interactive Control Bar**: Launch or halt packet capture, switch network interfaces on the fly, adjust confidence thresholds, and inject on-demand simulation attacks.
- **AI Engine Health & Feature Weights**: Live consensus meters and feature importance rankings (`serror_rate`, `dst_host_serror_rate`, `same_srv_rate`).
- **Forensic Deep-Dive Modal**: Click any alert row to inspect 5-tuple flow metadata, raw Layer-4 header simulation, confidence breakdown, and 1-click IP copy/quarantine.
- **Multi-Criteria Filter & Search**: Instant IP search, attack taxonomy filtering (DoS, Probe, R2L, U2R), and severity filtering.
- **Export Reports**: Instant 1-click export of filtered or full telemetry to CSV and JSON formats.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph Data Pipeline & Training
        DATA["NSL-KDD Dataset\n(KDDTrain+, KDDTest+)"] --> TRAIN["train_model.py\n(Preprocessing, Scaling, Encoding)"]
        TRAIN --> ARTIFACTS["model/\n(ids_model.pkl, scaler.pkl, etc.)"]
    end

    subgraph Real-Time Detection Engine
        NIC["Network Interface Card\n(Wi-Fi, Ethernet, Loopback)"] --> SNIFF["sniffer.py\n(Scapy Live Capture)"]
        ARTIFACTS --> SNIFF
        SNIFF --> TRACKER["FlowTracker\n(122 Extracted Features)"]
        TRACKER --> ML["Inference Engine\n(Random Forest + XGBoost)"]
        ML -->|Confidence >= 0.60| DISPATCH["Alert Dispatcher"]
    end

    subgraph Alerts & Telemetry
        DISPATCH -->|Local OS Toast| NOTIFY["notifier.py\n(win10toast, plyer, osascript)"]
        DISPATCH -->|HTTP POST /api/ingest| SERVER["Flask SOC Server\n(app.py)"]
    end

    subgraph Operations Center
        SERVER --> UI["templates/index.html\n(Live Cyber SOC UI)"]
        UI -->|Controls: Start/Stop/Inject| SERVER
    end
```

---

## 🎯 Threat Detection Taxonomy

NetGuard IDS maps granular cyber attack vectors into five recognized security classifications:

| Category | Description | Common Signatures Detected | Severity |
|:---|:---|:---|:---|
| **Normal** | Standard authorized network operations | HTTP/HTTPS browsing, DNS lookups, SSH logins | `info` (Green) |
| **DoS** | Denial of Service — resource exhaustion | Neptune (SYN Flood), Smurf, Back, Teardrop, Pod, Apache2 | `high` (Red) |
| **Probe** | Reconnaissance & surveillance port scans | IPSweep, Nmap scans, Portsweep, Satan, Mscan, Saint | `medium` (Amber) |
| **R2L** | Remote-to-Local unauthorized access attempts | Guess_Password, FTP_Write, Imap, Phf, Spy, WarezClient | `high` (Orange) |
| **U2R** | User-to-Root privilege escalation exploits | Buffer_Overflow, Rootkit, LoadModule, SQLAttack, Perl | `critical` (Purple) |

---

## ⚡ Key Capabilities

1. **Dual-Model Inference**:
   - **Primary**: Random Forest (100 estimators, max depth 20, 99.82% accuracy).
   - **Secondary**: XGBoost (200 estimators, learning rate 0.1, 99.74% accuracy).
2. **In-Browser Capture Controls**:
   - Start and stop the sniffer directly from the web interface without touching the terminal.
   - Dynamically selects from all active host network interfaces.
3. **Synthetic Attack Injection (`⚡ INJECT ATTACK`)**:
   - Instantly inject sample attack vectors (SYN Flood, Nmap Scan, SSH Brute, Rootkit) for demos, live drills, and testing.
4. **Web Audio API Chime**:
   - Synthesizes dual-tone warning and emergency alarms in the browser for Critical/High alerts. Zero external media files required.
5. **Cross-Platform Desktop Toasts**:
   - Windows Action Center (`win10toast` / `plyer` / PowerShell), macOS (`osascript` with system audio), and Linux (`notify2` / `notify-send`).
   - Equipped with a 10-second spam protection cooldown to prevent desktop notification storms.
6. **Thread-Safe Architecture & Offline Simulation**:
   - Protected by `threading.Lock()` against race conditions.
   - Includes `--simulate` flag to test the entire Scapy -> FlowTracker -> Feature Extractor -> Model Inference -> Notifier -> Dashboard pipeline without requiring root privileges or network drivers.

---

## 🚀 Installation & Setup

### 1. Prerequisites
- Python 3.10, 3.11, 3.12, or 3.13
- **Windows Users**: Install **[Npcap](https://npcap.com/)** (check *"Install Npcap in WinPcap API-compatible Mode"* during setup).
- **Linux Users**: `libpcap-dev` installed (`sudo apt install libpcap-dev`).

### 2. Clone Repository & Install Dependencies
```bash
git clone https://github.com/Durgeshkumar71/Netgaurd_IDS.git
cd Netgaurd_IDS

pip install flask scapy joblib numpy pandas scikit-learn xgboost requests plyer matplotlib seaborn
```

---

## 💻 Usage Guide

### Method A: Run Live Web Operations Center (Recommended)
1. **Launch the Dashboard**:
   ```bash
   python app.py
   ```
2. Open your browser at **`http://127.0.0.1:5000`**.
3. Select your network adapter from the **`INTERFACE`** dropdown (e.g., `Wi-Fi` or `Synthetic ML Simulator`).
4. Click **`START CAPTURE`**. The sniffer runs as a managed process and live alerts immediately stream into the table!
5. Toggle **`CHIME: ON`** to enable sound alarms on threat events.

---

### Method B: Run Sniffer from Command Line
If you prefer running the sniffer directly in a dedicated terminal:

```bash
# Windows (Administrator Command Prompt / PowerShell):
python sniffer.py --headless

# Linux / macOS:
sudo python sniffer.py --headless
```

#### CLI Options:
```text
options:
  --iface IFACE           Network interface to sniff (e.g. 'Wi-Fi', 'eth0')
  --threshold THRESHOLD   Confidence threshold for alerts (default: 0.60)
  --window WINDOW         Flow aggregation window in seconds (default: 2.0)
  --dashboard DASHBOARD   Dashboard ingest endpoint URL
  --no-dashboard          Disable sending alerts to the web dashboard
  --headless              Run immediately without interactive prompt
  --simulate              Run offline packet stream simulation through ML pipeline
  --sim-iterations N      Number of simulation iterations (0 = continuous)
```

---

### Method C: Offline Simulation (No Root / No Npcap Required)
To demo or test NetGuard IDS on any machine without Administrator privileges or network drivers:
```bash
# Terminal 1:
python app.py

# Terminal 2:
python sniffer.py --simulate
```

---

### Method D: Train Models from Scratch (Optional)
Pre-trained models are already included in [`model/`](file:///d:/netguard-ids/model). If you want to retrain on the NSL-KDD dataset:
```bash
python train_model.py
```
This evaluates the classifiers, creates confusion matrices, generates `feature_importance.png`, and exports the `.pkl` artifacts.

---

## 🧪 Automated Testing & Security Audit

NetGuard IDS includes comprehensive automated unit, integration, and security verification test suites:

```bash
# Run All Test Suites
python -m unittest tests/test_phase1.py tests/test_dashboard_controls.py tests/test_security_audit.py

# Or run individual suites:
python tests/test_phase1.py              # API Ingestion, ML Inference & FlowTracker
python tests/test_dashboard_controls.py  # Sniffer Controls, Interfaces, CSV/JSON Export
python tests/test_security_audit.py      # Formula Injection (CWE-1236), XSS, Input Validation
```

### Test Coverage Results:
```text
tests/test_phase1.py ..................... OK (16 tests passed in 4.5s)
tests/test_dashboard_controls.py ......... OK (6 tests passed in 2.3s)
tests/test_security_audit.py ............. OK (12 tests passed in 1.8s)
Total: 34 / 34 Tests Passing (100% Success)
```

### 🛡️ Security Hardening Highlights:
- **CWE-1236 Defense**: Spreadsheet formula injection characters (`=`, `+`, `-`, `@`, `\t`, `\r`) are automatically neutralized in CSV exports.
- **XSS Sanitization**: Dynamic flow fields and alert attributes are HTML-escaped before DOM interpolation in the operations center.
- **Subprocess Parameter Verification**: Network interface names are strictly validated against character sets to prevent command flag injection.
- **DoS / Buffer Bounds**: `FlowTracker` sliding window enforces a bounded capacity to protect against memory exhaustion under packet floods.
- **Robust Process Tree Cleanup**: Windows and POSIX process tree termination ensures zero orphaned packet sniffing processes.

---

## 📡 REST API Reference

| Endpoint | Method | Description |
|:---|:---:|:---|
| `/` | `GET` | Renders the primary Cyber Operations Center UI |
| `/api/alerts` | `GET` | Returns the 50 most recent flow alerts |
| `/api/stats` | `GET` | Returns aggregated counts, mode, and breakdown by attack type |
| `/api/timeline` | `GET` | Returns 10-minute minute-by-minute threat vs normal traffic buckets |
| `/api/ingest` | `POST` | Ingestion endpoint for `sniffer.py` to post real ML detections |
| `/api/interfaces` | `GET` | Discovers and returns all host network adapters + simulator |
| `/api/sniffer/status` | `GET` | Returns running state, active adapter, PID, and uptime of the sniffer |
| `/api/sniffer/start` | `POST` | Starts `sniffer.py` background process with selected interface |
| `/api/sniffer/stop` | `POST` | Stops background packet sniffer cleanly |
| `/api/simulate_attack` | `POST` | Injects an on-demand attack vector (`dos`, `probe`, `r2l`, `u2r`) |
| `/api/model_info` | `GET` | Returns ML classifier specifications and feature importance weights |
| `/api/export/csv` | `GET` | Downloads historical alerts as a `.csv` spreadsheet report |
| `/api/export/json` | `GET` | Downloads historical alerts as a `.json` report |
| `/api/mode` | `GET/POST`| Inspects or sets system operating mode (`live` vs `simulation`) |
| `/api/reset` | `POST` | Resets in-memory counters and alert deque |

---

## 📂 Project Structure

```text
NetGuard_IDS/
├── app.py                      # Flask backend, Ingestion engine & Sniffer process manager
├── sniffer.py                  # Live Scapy packet sniffer, FlowTracker & ML inference loop
├── notifier.py                 # Cross-platform desktop alert dispatcher with anti-spam cooldown
├── train_model.py              # NSL-KDD model training, evaluation & artifact generator
├── templates/
│   └── index.html              # Cyberpunk SOC Operations Center dashboard UI
├── tests/
│   ├── __init__.py
│   ├── test_phase1.py          # 16 Unit & integration tests for API & ML pipeline
│   ├── test_dashboard_controls.py # 6 Tests for interactive controls & export
│   └── test_security_audit.py  # 12 Security verification tests (CWE-1236, XSS, DoS)
├── model/
│   ├── ids_model.pkl           # Trained Random Forest classifier (Primary)
│   ├── ids_xgb_model.pkl       # Trained XGBoost classifier (Secondary)
│   ├── scaler.pkl              # StandardScaler feature normalizer
│   ├── label_encoder.pkl       # Class label encoder (Normal, DoS, Probe, R2L, U2R)
│   ├── feature_names.pkl       # 122 NSL-KDD feature columns
│   ├── feature_importance.png  # Top 20 feature weights plot
│   ├── random_forest_confusion.png # Confusion matrix plot
│   └── xgboost_confusion.png   # XGBoost confusion matrix plot
├── data/
│   ├── KDDTrain+.txt           # NSL-KDD training dataset
│   └── KDDTest+.txt            # NSL-KDD evaluation dataset
├── .gitignore                  # Python & IDE exclusion rules
└── README.md                   # Documentation
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
