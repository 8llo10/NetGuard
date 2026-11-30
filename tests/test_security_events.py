"""Regression tests for network incidents, cooldown and independent delivery."""
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from netguard.inventory import connect, ingest_scan, recent_security_events
from netguard.security_events import monitor_health
from netguard.notifications import dispatch_one, notification_content


class SecurityEventTests(unittest.TestCase):
    network = "192.168.1.0/24"
    a = "02:00:00:00:00:41"
    b = "02:00:00:00:00:42"

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.con = connect(str(Path(self.directory.name) / "inventory.sqlite3"))
        self.addCleanup(self.con.close)

    def scan(self, stamp, rows=(), **kwargs):
        with patch("netguard.inventory.utc_now", return_value=stamp):
            return ingest_scan(self.con, self.network, list(rows), desktop_enabled=True, **kwargs)

    def kinds(self):
        return [r[0] for r in self.con.execute("SELECT event_type FROM network_events ORDER BY id")]

    def test_conflict_and_cooldown(self):
        rows = [{"mac": self.a, "ip": "192.168.1.41"}, {"mac": self.b, "ip": "192.168.1.41"}]
        self.scan("2026-11-29T10:00:00+00:00", rows)
        self.scan("2026-11-29T10:01:00+00:00", rows)
        self.assertEqual(self.kinds(), ["IP_CONFLICT"])
        self.scan("2026-11-29T10:30:00+00:00", rows)
        self.assertEqual(self.kinds(), ["IP_CONFLICT", "IP_CONFLICT"])

    def test_ip_changes_and_dhcp_reuse_are_distinct(self):
        self.scan("2026-11-29T10:00:00+00:00", [{"mac": self.a, "ip":"192.168.1.41"}])
        self.scan("2026-11-29T10:01:00+00:00", [{"mac": self.a, "ip":"192.168.1.42"}])
        self.scan("2026-11-29T10:02:00+00:00", [{"mac": self.b, "ip":"192.168.1.41"}])
        self.assertEqual(self.kinds(), ["DEVICE_IP_CHANGED", "IP_OWNER_CHANGED"])

    def test_health_without_fake_devices_or_scans(self):
        with self.con:
            for _ in range(5):
                monitor_health(self.con, self.network, success=False, desktop=True)
        self.assertEqual(self.kinds(), ["MONITORING_FAILURE"])
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 0)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM devices").fetchone()[0], 0)
        with self.con:
            monitor_health(self.con, self.network, success=True, desktop=True)
        self.assertEqual(self.kinds(), ["MONITORING_FAILURE", "MONITORING_RESTORED"])
        messages = []
        self.assertTrue(dispatch_one(self.con, messages.append, channel="desktop", network_event=True))
        self.assertIn("Monitoring failed", notification_content(messages[0])[0])
        self.assertTrue(dispatch_one(self.con, messages.append, channel="desktop", network_event=True))
        self.assertFalse(dispatch_one(self.con, messages.append, channel="desktop", network_event=True))
        self.assertEqual(len(recent_security_events(self.con)), 2)

    def test_gateway_change_requires_two_observations(self):
        for minute, mac in [(0,self.a),(1,self.b),(2,self.b)]:
            self.scan(f"2026-11-29T10:0{minute}:00+00:00", gateway_observation=("192.168.1.1",mac))
            self.assertEqual(self.kinds(), [] if minute < 2 else ["GATEWAY_MAC_CHANGED"])

    def test_snapshot_only_is_not_conflict(self):
        self.scan("2026-11-29T10:00:00+00:00", router=[
            {"mac": self.a, "ip": "192.168.1.41"},
            {"mac": self.b, "ip": "192.168.1.41"},
        ])
        self.assertEqual(self.kinds(), [])
