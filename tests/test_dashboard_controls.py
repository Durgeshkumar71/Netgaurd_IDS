"""
NetGuard IDS — Dashboard Controls Test Suite
=============================================
Automated verification for all user-requested interactive dashboard controls:
  1. Sniffer Start/Stop Toggle (/api/sniffer/start, /api/sniffer/stop, /api/sniffer/status)
  2. Network Interface Selector (/api/interfaces)
  3. Audio Alert Chime UI Elements & Configurable Toggle
  4. Filter/Search Bar UI Elements & API Data Matching
  5. Export Alerts to CSV / JSON Report (/api/export/csv, /api/export/json)
"""

import os
import sys
import json
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import app, alerts, stats, data_lock, sniffer_process


class TestDashboardControls(unittest.TestCase):
    """Test new dashboard interactive control endpoints and UI."""

    def setUp(self):
        self.client = app.test_client()
        with data_lock:
            alerts.clear()
            stats["total"] = 0
            stats["live_count"] = 0
            for k in ["dos", "probe", "r2l", "u2r", "normal"]:
                stats[k] = 0

            # Seed a sample alert for export and filtering tests
            now_str = "12:00:00"
            alerts.appendleft({
                "id": 1,
                "timestamp": now_str,
                "time_min": "12:00",
                "src_ip": "192.168.1.100",
                "dst_ip": "10.0.0.1",
                "port": 80,
                "protocol": "TCP",
                "service": "http",
                "flag": "SF",
                "attack_type": "dos",
                "label": "Denial of Service",
                "confidence": 0.985,
                "severity": "high",
                "color": "red",
                "source": "live",
            })
            alerts.appendleft({
                "id": 2,
                "timestamp": now_str,
                "time_min": "12:00",
                "src_ip": "10.0.0.55",
                "dst_ip": "192.168.1.1",
                "port": 22,
                "protocol": "TCP",
                "service": "ssh",
                "flag": "SF",
                "attack_type": "u2r",
                "label": "User to Root",
                "confidence": 0.992,
                "severity": "critical",
                "color": "purple",
                "source": "live",
            })
            stats["total"] = 2
            stats["dos"] = 1
            stats["u2r"] = 1
            stats["live_count"] = 2

    def tearDown(self):
        """Ensure any started sniffer process is stopped after test."""
        try:
            self.client.post("/api/sniffer/stop")
        except Exception:
            pass

    def test_interfaces_endpoint(self):
        """Verify /api/interfaces returns a list of network interfaces."""
        res = self.client.get("/api/interfaces")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)
        self.assertGreater(len(data), 0)
        # Simulation option must be present
        sim_iface = next((i for i in data if i["id"] == "simulation"), None)
        self.assertIsNotNone(sim_iface)
        self.assertEqual(sim_iface["name"], "Synthetic ML Simulator")

    def test_sniffer_status_initial(self):
        """Verify /api/sniffer/status returns initial sniffer process state."""
        res = self.client.get("/api/sniffer/status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("running", data)
        self.assertIn("interface", data)

    def test_sniffer_start_and_stop_lifecycle(self):
        """Verify starting and stopping sniffer via API endpoints."""
        # Start sniffer with simulation interface
        start_res = self.client.post("/api/sniffer/start", json={
            "interface": "simulation",
            "threshold": 0.75
        })
        self.assertEqual(start_res.status_code, 200)
        start_data = start_res.get_json()
        self.assertIn(start_data["status"], ("started", "already_running"))

        # Verify status endpoint reflects running
        status_res = self.client.get("/api/sniffer/status")
        self.assertEqual(status_res.status_code, 200)
        status_data = status_res.get_json()
        self.assertTrue(status_data["running"])
        self.assertEqual(status_data["interface"], "simulation")

        # Give it a moment to run
        time.sleep(1.0)

        # Stop sniffer
        stop_res = self.client.post("/api/sniffer/stop")
        self.assertEqual(stop_res.status_code, 200)
        stop_data = stop_res.get_json()
        self.assertEqual(stop_data["status"], "stopped")
        self.assertFalse(stop_data["sniffer"]["running"])

        # Check status again
        status_res2 = self.client.get("/api/sniffer/status")
        self.assertFalse(status_res2.get_json()["running"])

    def test_export_csv_endpoint(self):
        """Verify /api/export/csv generates valid CSV download."""
        res = self.client.get("/api/export/csv")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.mimetype, "text/csv")
        self.assertIn("Content-Disposition", res.headers)
        self.assertIn("netguard_alerts_", res.headers["Content-Disposition"])

        csv_text = res.data.decode("utf-8")
        lines = csv_text.strip().split("\r\n") if "\r\n" in csv_text else csv_text.strip().split("\n")
        self.assertGreaterEqual(len(lines), 3)  # Header + 2 seeded alerts
        self.assertIn("Source IP", lines[0])
        self.assertIn("192.168.1.100", csv_text)
        self.assertIn("10.0.0.55", csv_text)

    def test_export_json_endpoint(self):
        """Verify /api/export/json generates valid JSON download."""
        res = self.client.get("/api/export/json")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.mimetype, "application/json")
        self.assertIn("Content-Disposition", res.headers)

        data = json.loads(res.data.decode("utf-8"))
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 2)
        ips = [a["src_ip"] for a in data]
        self.assertIn("192.168.1.100", ips)
        self.assertIn("10.0.0.55", ips)

    def test_html_ui_elements_present(self):
        """Verify all requested interactive control elements exist in index.html."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # 1. Sniffer controls
        self.assertIn('id="btn-toggle-sniffer"', html)
        self.assertIn('id="iface-select"', html)
        self.assertIn('id="threshold-select"', html)
        self.assertIn('id="sniffer-status-chip"', html)

        # 2. Audio Chime controls
        self.assertIn('id="btn-audio-toggle"', html)
        self.assertIn('id="btn-audio-test"', html)
        self.assertIn('playThreatChime', html)

        # 3. Filter & Search Bar
        self.assertIn('id="filter-ip"', html)
        self.assertIn('id="filter-attack"', html)
        self.assertIn('id="filter-severity"', html)
        self.assertIn('id="btn-clear-filters"', html)
        self.assertIn('id="filter-count-badge"', html)

        # 4. Export Buttons
        self.assertIn('id="btn-export-csv"', html)
        self.assertIn('id="btn-export-json"', html)
        self.assertIn('exportFilteredCSV', html)
        self.assertIn('exportFilteredJSON', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
