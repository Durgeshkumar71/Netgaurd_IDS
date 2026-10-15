"""
NetGuard IDS — Security Audit & Vulnerability Verification Suite
================================================================
Automated test suite verifying fixes for:
  - CSV Formula / Spreadsheet Injection Defense (CWE-1236)
  - Input Validation & Length Bounding in Ingest API (/api/ingest)
  - Subprocess Argument & Interface Name Validation (/api/sniffer/start)
  - Memory Exhaustion / Buffer Overrun Protection in FlowTracker
  - Process Tree Termination Safety
"""

import os
import sys
import unittest
import io
import csv

# Add root directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import (
    app, alerts, stats, data_lock, DATA_SOURCE,
    sanitize_csv_cell, kill_process_tree, IFACE_ALLOWED_PATTERN
)
from sniffer import FlowTracker, MAX_TRACKER_BUFFER


class TestSecurityHardening(unittest.TestCase):
    """Test suite covering defensive security mechanisms across NetGuard IDS."""

    def setUp(self):
        self.client = app.test_client()
        with data_lock:
            alerts.clear()
            stats["total"] = 0
            stats["live_count"] = 0
            for k in ["dos", "probe", "r2l", "u2r", "normal"]:
                stats[k] = 0

    # ─────────────────────────────────────────────────────────────
    #  1. CSV / Formula Injection Tests (CWE-1236)
    # ─────────────────────────────────────────────────────────────
    def test_sanitize_csv_cell_formula_prefixes(self):
        """Verify formula command characters are neutralized with leading apostrophe."""
        dangerous_payloads = [
            "=cmd|'/C calc'!A0",
            "+12345",
            "-2+3*cmd|' /C calc'!A0",
            "@SUM(1+1)*cmd|' /C calc'!A0",
            "\t=1+1",
            "\r=1+1",
        ]
        for p in dangerous_payloads:
            sanitized = sanitize_csv_cell(p)
            self.assertTrue(
                sanitized.startswith("'"),
                f"Payload '{p}' was not neutralized: '{sanitized}'"
            )

    def test_sanitize_csv_cell_benign_values(self):
        """Verify benign numbers and strings remain intact."""
        self.assertEqual(sanitize_csv_cell("192.168.1.1"), "192.168.1.1")
        self.assertEqual(sanitize_csv_cell(80), "80")
        self.assertEqual(sanitize_csv_cell(None), "")
        self.assertEqual(sanitize_csv_cell("normal"), "normal")

    def test_csv_export_endpoint_neutralizes_injection(self):
        """Verify /api/export/csv escapes formula injection in ingested alerts."""
        malicious_payload = {
            "src_ip"     : "=cmd|'/C calc'!A0",
            "dst_ip"     : "+cmd|'/C calc'!A0",
            "port"       : 80,
            "protocol"   : "-TCP",
            "service"    : "@http",
            "flag"       : "\tSF",
            "attack_type": "dos",
            "confidence" : 0.95,
        }
        res_ingest = self.client.post("/api/ingest", json=malicious_payload)
        self.assertEqual(res_ingest.status_code, 201)

        # Download CSV export
        res_csv = self.client.get("/api/export/csv")
        self.assertEqual(res_csv.status_code, 200)
        csv_text = res_csv.data.decode("utf-8")

        reader = csv.reader(io.StringIO(csv_text))
        rows = list(reader)
        self.assertGreaterEqual(len(rows), 2)  # Header + 1 data row

        data_row = rows[1]
        src_ip = data_row[2]
        dst_ip = data_row[3]
        proto = data_row[5]
        service = data_row[6]
        flag = data_row[7]

        self.assertTrue(src_ip.startswith("'="), f"src_ip not escaped: {src_ip}")
        self.assertTrue(dst_ip.startswith("'+"), f"dst_ip not escaped: {dst_ip}")
        self.assertTrue(proto.startswith("'-"), f"proto not escaped: {proto}")
        self.assertTrue(service.startswith("'@"), f"service not escaped: {service}")
        self.assertTrue(flag.startswith("'\t"), f"flag not escaped: {flag}")

    # ─────────────────────────────────────────────────────────────
    #  2. Ingest API Input Validation & Bounding
    # ─────────────────────────────────────────────────────────────
    def test_ingest_port_bounds(self):
        """Verify out-of-range and invalid ports are safely clamped to 0."""
        cases = [
            ({"port": 99999}, 0),
            ({"port": -1}, 0),
            ({"port": "invalid_port"}, 0),
            ({"port": 443}, 443),
        ]
        for payload, expected_port in cases:
            base = {
                "src_ip": "1.1.1.1",
                "attack_type": "probe",
                **payload
            }
            res = self.client.post("/api/ingest", json=base)
            self.assertEqual(res.status_code, 201)

            with data_lock:
                latest = alerts[0]
                self.assertEqual(latest["port"], expected_port)

    def test_ingest_confidence_bounds(self):
        """Verify out-of-bounds confidence values clamp safely to 0.85."""
        cases = [
            ({"confidence": 1.5}, 0.85),
            ({"confidence": -0.2}, 0.85),
            ({"confidence": "not_a_float"}, 0.85),
            ({"confidence": 0.923}, 0.923),
        ]
        for payload, expected_conf in cases:
            base = {
                "src_ip": "1.1.1.1",
                "attack_type": "probe",
                **payload
            }
            res = self.client.post("/api/ingest", json=base)
            self.assertEqual(res.status_code, 201)

            with data_lock:
                latest = alerts[0]
                self.assertAlmostEqual(latest["confidence"], expected_conf, places=2)

    def test_ingest_string_length_truncation(self):
        """Verify excessively large strings are bounded to prevent memory bloat."""
        giant_ip = "192.168.1." + "9" * 300
        payload = {
            "src_ip": giant_ip,
            "dst_ip": giant_ip,
            "attack_type": "dos",
        }
        res = self.client.post("/api/ingest", json=payload)
        self.assertEqual(res.status_code, 201)

        with data_lock:
            latest = alerts[0]
            self.assertLessEqual(len(latest["src_ip"]), 64)
            self.assertLessEqual(len(latest["dst_ip"]), 64)

    def test_ingest_invalid_payload_error(self):
        """Verify non-JSON or non-dict payloads return HTTP 400 Bad Request."""
        res1 = self.client.post("/api/ingest", data="not json", content_type="text/plain")
        self.assertEqual(res1.status_code, 400)

        res2 = self.client.post("/api/ingest", json=["list", "not", "dict"])
        self.assertEqual(res2.status_code, 400)

    # ─────────────────────────────────────────────────────────────
    #  3. Subprocess Interface & Threshold Validation
    # ─────────────────────────────────────────────────────────────
    def test_sniffer_start_rejects_flag_injection(self):
        """Verify interfaces starting with '-' (flag injection) are rejected."""
        res = self.client.post("/api/sniffer/start", json={"interface": "--headless"})
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertEqual(data["status"], "error")

    def test_sniffer_start_rejects_command_injection_chars(self):
        """Verify dangerous characters like semicolon, pipe, ampersand are rejected."""
        malicious_ifaces = [
            "eth0; rm -rf /",
            "eth0 && calc.exe",
            "eth0 | nc -e /bin/sh",
            "eth0`id`",
            "eth0$(whoami)",
        ]
        for iface in malicious_ifaces:
            res = self.client.post("/api/sniffer/start", json={"interface": iface})
            self.assertEqual(
                res.status_code, 400,
                f"Malicious interface '{iface}' was unexpectedly accepted."
            )

    def test_sniffer_start_allows_safe_interface_names(self):
        """Verify valid interface strings match allowed regex."""
        valid_ifaces = [
            "Ethernet 2",
            "Wi-Fi",
            "eth0",
            "wlan0.1",
            "simulation",
            "Intel(R) Wi-Fi 6 AX201 160MHz",
            "vEthernet (Default Switch)",
        ]
        for iface in valid_ifaces:
            self.assertTrue(
                bool(IFACE_ALLOWED_PATTERN.match(iface)),
                f"Valid interface name rejected by regex: {iface}"
            )

    # ─────────────────────────────────────────────────────────────
    #  4. FlowTracker Buffer Exhaustion Protection
    # ─────────────────────────────────────────────────────────────
    def test_flow_tracker_buffer_limit(self):
        """Verify FlowTracker does not exceed MAX_TRACKER_BUFFER under packet floods."""
        tracker = FlowTracker(window=1.0)
        # Add 120 packets to a tracker with lowered limit for fast unit test
        original_max = MAX_TRACKER_BUFFER
        import sniffer
        sniffer.MAX_TRACKER_BUFFER = 50

        try:
            for i in range(120):
                tracker.add({
                    "ts": 1000.0 + i,
                    "src": "10.0.0.1",
                    "dst": "10.0.0.2",
                    "size": 64,
                    "proto": "tcp",
                    "sport": 1234,
                    "dport": 80,
                    "flags": "SF",
                })
            # Buffer should be bounded
            self.assertLessEqual(len(tracker.packets), 50)
            self.assertEqual(tracker.total_captured, 120)
        finally:
            sniffer.MAX_TRACKER_BUFFER = original_max

    # ─────────────────────────────────────────────────────────────
    #  5. Process Tree Safety
    # ─────────────────────────────────────────────────────────────
    def test_kill_process_tree_none_safety(self):
        """Verify kill_process_tree handles None without throwing exceptions."""
        try:
            kill_process_tree(None)
        except Exception as e:
            self.fail(f"kill_process_tree(None) raised exception: {e}")


if __name__ == "__main__":
    unittest.main()
