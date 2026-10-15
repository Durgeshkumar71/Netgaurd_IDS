"""
NetGuard IDS — Phase 1 Test Suite
===================================
Automated verification for Phase 1 enhancements:
  - App.py Ingestion Endpoint (/api/ingest), Thread-safety, & Mode Switching
  - Notifier.py Integration, Cooldown, & Safe Terminal Printing
  - Sniffer.py FlowTracker, Feature Extraction, & ML Inference Pipeline
  - End-to-End Sniffer -> Dashboard Integration
"""

import os
import sys
import time
import unittest
import numpy as np

# Ensure root directory is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import app, alerts, stats, data_lock, DATA_SOURCE
import notifier
import sniffer


class TestDashboardAPI(unittest.TestCase):
    """Test Flask dashboard endpoints and ingestion engine."""

    def setUp(self):
        self.client = app.test_client()
        # Reset state before each test
        with data_lock:
            alerts.clear()
            stats["total"] = 0
            stats["live_count"] = 0
            for k in ["dos", "probe", "r2l", "u2r", "normal"]:
                stats[k] = 0

    def test_index_page(self):
        """Verify web dashboard renders successfully."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"NetGuard", res.data)
        self.assertIn(b"LIVE ML INGESTION", res.data)

    def test_api_stats_initial(self):
        """Verify /api/stats returns valid schema."""
        res = self.client.get("/api/stats")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("total", data)
        self.assertIn("threats", data)
        self.assertIn("breakdown", data)
        self.assertIn("mode", data)
        self.assertEqual(len(data["breakdown"]), 5)

    def test_api_alerts_empty(self):
        """Verify /api/alerts returns an empty list initially."""
        res = self.client.get("/api/alerts")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json(), [])

    def test_api_timeline(self):
        """Verify /api/timeline returns 10 minute slots."""
        res = self.client.get("/api/timeline")
        self.assertEqual(res.status_code, 200)
        timeline = res.get_json()
        self.assertEqual(len(timeline), 10)
        for slot in timeline:
            self.assertIn("time", slot)
            self.assertIn("threats", slot)
            self.assertIn("normal", slot)

    def test_api_ingest_success(self):
        """Verify POST /api/ingest processes alerts and switches to 'live' mode."""
        payload = {
            "src_ip"     : "192.168.1.105",
            "dst_ip"     : "10.0.0.1",
            "port"       : 80,
            "protocol"   : "TCP",
            "service"    : "http",
            "flag"       : "S0",
            "attack_type": "dos",
            "confidence" : 0.965,
        }
        res = self.client.post("/api/ingest", json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["mode"], "live")
        self.assertEqual(data["id"], 1)

        # Verify alert appears in /api/alerts
        res_alerts = self.client.get("/api/alerts")
        alert_list = res_alerts.get_json()
        self.assertEqual(len(alert_list), 1)
        top = alert_list[0]
        self.assertEqual(top["src_ip"], "192.168.1.105")
        self.assertEqual(top["attack_type"], "dos")
        self.assertEqual(top["severity"], "high")
        self.assertEqual(top["source"], "live")

        # Verify stats updated
        res_stats = self.client.get("/api/stats")
        stats_data = res_stats.get_json()
        self.assertEqual(stats_data["total"], 1)
        self.assertEqual(stats_data["threats"], 1)
        self.assertEqual(stats_data["live_count"], 1)
        self.assertEqual(stats_data["mode"], "live")

    def test_api_ingest_invalid_payload(self):
        """Verify /api/ingest returns 400 on empty or invalid payload."""
        res = self.client.post("/api/ingest", data="invalid non-json")
        self.assertEqual(res.status_code, 400)

    def test_api_mode_toggle(self):
        """Verify /api/mode can inspect and set operating mode."""
        res = self.client.get("/api/mode")
        self.assertEqual(res.status_code, 200)

        # Toggle to simulation
        res_post = self.client.post("/api/mode", json={"mode": "simulation"})
        self.assertEqual(res_post.status_code, 200)
        self.assertEqual(res_post.get_json()["mode"], "simulation")

        # Toggle to live
        res_live = self.client.post("/api/mode", json={"mode": "live"})
        self.assertEqual(res_live.status_code, 200)
        self.assertEqual(res_live.get_json()["mode"], "live")


class TestNotifierModule(unittest.TestCase):
    """Test desktop notifier, cooldown timer, and platform safety."""

    def test_notifier_backend_detected(self):
        """Ensure an OS and backend are detected."""
        self.assertIsNotNone(notifier.OS)
        self.assertIsNotNone(notifier.BACKEND)

    def test_alert_popup_normal_skipped(self):
        """Verify normal traffic does not trigger alerts."""
        notifier._last_notified.clear()
        notifier.alert_popup("normal", "192.168.1.1", 0.99)
        self.assertNotIn("normal", notifier._last_notified)

    def test_alert_popup_threat_cooldown(self):
        """Verify threat alert registers timestamp and cooldown prevents spam."""
        notifier._last_notified.clear()
        # First popup should set timestamp
        notifier.alert_popup("probe", "10.0.0.99", 0.88, dst_port=22)
        self.assertIn("probe", notifier._last_notified)
        first_time = notifier._last_notified["probe"]

        # Immediate second popup for same type must be skipped
        notifier.alert_popup("probe", "10.0.0.100", 0.92, dst_port=22)
        second_time = notifier._last_notified["probe"]
        self.assertEqual(first_time, second_time)

    def test_startup_and_shutdown_safe(self):
        """Ensure notify_startup and notify_shutdown execute cleanly."""
        try:
            notifier.notify_startup()
            notifier.notify_shutdown(total_packets=100, total_threats=5)
        except Exception as e:
            self.fail(f"Notifier helper functions threw unexpected error: {e}")


class TestFlowTrackerAndML(unittest.TestCase):
    """Test Scapy FlowTracker, feature extraction, and ML model inference."""

    @classmethod
    def setUpClass(cls):
        cls.model, cls.scaler, cls.encoder, cls.features = sniffer.load_model()

    def test_model_loaded_successfully(self):
        """Verify all artifacts loaded with valid shapes."""
        self.assertIsNotNone(self.model)
        self.assertIsNotNone(self.scaler)
        self.assertEqual(len(self.encoder.classes_), 5)
        self.assertEqual(len(self.features), 122)

    def test_flow_tracker_packet_accumulation(self):
        """Test adding and flushing packet buffer."""
        ft = sniffer.FlowTracker(window=1.0)
        self.assertEqual(len(ft.flush()), 0)

        ft.add({
            "ts": time.time(), "src": "1.1.1.1", "dst": "2.2.2.2",
            "size": 64, "proto": "tcp", "sport": 1234, "dport": 80, "flags": "S"
        })
        ft.add({
            "ts": time.time(), "src": "1.1.1.1", "dst": "2.2.2.2",
            "size": 128, "proto": "tcp", "sport": 1234, "dport": 80, "flags": "SF"
        })
        self.assertEqual(ft.total_captured, 2)

        flushed = ft.flush()
        self.assertEqual(len(flushed), 2)
        # Buffer should now be empty
        self.assertEqual(len(ft.flush()), 0)

    def test_feature_extraction_vector_shape(self):
        """Verify extracted feature vectors match 122 NSL-KDD features."""
        ft = sniffer.FlowTracker(window=1.0)
        pkts = [
            {"ts": 100.0, "src": "192.168.1.10", "dst": "10.0.0.1", "size": 60,
             "proto": "tcp", "sport": 54321, "dport": 80, "flags": "S"},
            {"ts": 100.5, "src": "192.168.1.10", "dst": "10.0.0.1", "size": 60,
             "proto": "tcp", "sport": 54321, "dport": 80, "flags": "S"},
        ]
        X_raw, samples = ft.extract_features(pkts, self.features)
        self.assertEqual(X_raw.shape, (1, 122))
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["src_ip"], "192.168.1.10")
        self.assertEqual(samples[0]["port"], 80)

    def test_end_to_end_ml_prediction(self):
        """Verify scaling and model prediction produces valid class and probability."""
        ft = sniffer.FlowTracker(window=1.0)
        # Simulate SYN flood packets
        pkts = [
            {"ts": 100.0 + i*0.01, "src": "192.168.1.99", "dst": "10.0.0.5",
             "size": 54, "proto": "tcp", "sport": 20000 + i, "dport": 80, "flags": "S"}
            for i in range(50)
        ]
        X_raw, samples = ft.extract_features(pkts, self.features)
        X = self.scaler.transform(X_raw)

        pred = self.model.predict(X)
        probs = self.model.predict_proba(X)
        label = self.encoder.inverse_transform(pred)[0]

        self.assertIn(label, self.encoder.classes_)
        self.assertAlmostEqual(float(np.sum(probs[0])), 1.0, places=4)
        conf = float(probs[0][pred[0]])
        self.assertGreaterEqual(conf, 0.0)
        self.assertLessEqual(conf, 1.0)


class TestEndToEndSnifferDashboard(unittest.TestCase):
    """Test full integration from sniffer push to dashboard state."""

    def setUp(self):
        self.client = app.test_client()
        with data_lock:
            alerts.clear()
            stats["total"] = 0
            stats["live_count"] = 0

    def test_push_and_query_pipeline(self):
        """Simulate sniffer ML alert push and verify dashboard reflection."""
        # 1. Prepare alert from ML inference
        sim_alert = {
            "src_ip"     : "172.16.0.44",
            "dst_ip"     : "192.168.1.1",
            "port"       : 22,
            "protocol"   : "TCP",
            "service"    : "ssh",
            "flag"       : "SF",
            "attack_type": "r2l",
            "confidence" : 0.912,
        }

        # 2. Ingest via API
        post_res = self.client.post("/api/ingest", json=sim_alert)
        self.assertEqual(post_res.status_code, 201)

        # 3. Verify top alert matches
        get_res = self.client.get("/api/alerts")
        alerts_data = get_res.get_json()
        self.assertEqual(len(alerts_data), 1)
        alert = alerts_data[0]
        self.assertEqual(alert["src_ip"], "172.16.0.44")
        self.assertEqual(alert["attack_type"], "r2l")
        self.assertEqual(alert["port"], 22)
        self.assertEqual(alert["severity"], "high")

        # 4. Verify mode switched to live
        stats_res = self.client.get("/api/stats")
        stats_info = stats_res.get_json()
        self.assertEqual(stats_info["mode"], "live")
        self.assertEqual(stats_info["live_count"], 1)
        self.assertEqual(stats_info["threats"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
