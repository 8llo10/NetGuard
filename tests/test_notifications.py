"""Alert cooldown and delivery state regression checks."""
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from netguard.inventory import connect, ingest_scan, recent_alerts
from netguard.notifications import dispatch_one


class NotificationTests(unittest.TestCase):
    def test_cooldown_persistence_and_single_delivery(self):
        mac = "02:00:00:00:00:42"
        observations = [{"mac": mac, "ip": "192.168.1.42"}]
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "inventory.sqlite3")
            def scan(stamp):
                with closing(connect(path)) as con, patch("netguard.inventory.utc_now", return_value=stamp):
                    ingest_scan(con, "192.168.1.0/24", observations, email_enabled=True)
            scan("2026-11-29T10:00:00+00:00")
            scan("2026-11-29T10:29:59+00:00")
            with closing(connect(path)) as con:
                self.assertEqual(len(recent_alerts(con)), 1)
                delivered = []
                self.assertTrue(dispatch_one(con, delivered.append))
                self.assertFalse(dispatch_one(con, delivered.append))
                self.assertEqual(len(delivered), 1)
                self.assertEqual(recent_alerts(con)[0]["email_status"], "SENT")
            scan("2026-11-29T10:30:00+00:00")
            with closing(connect(path)) as con:
                self.assertEqual(recent_alerts(con)[0]["event_type"], "UNKNOWN_DEVICE_REMINDER")
                self.assertEqual(len(recent_alerts(con)), 2)
                with con:
                    con.execute("UPDATE devices SET trust_status='TRUSTED' WHERE mac=?", (mac,))
                self.assertFalse(dispatch_one(con, delivered.append))
                self.assertEqual(recent_alerts(con)[0]["email_status"], "CANCELLED")
            scan("2026-11-29T11:30:00+00:00")
            with closing(connect(path)) as con:
                self.assertEqual(len(recent_alerts(con)), 2)

    def test_ambiguous_delivery_is_not_resent(self):
        with tempfile.TemporaryDirectory() as directory:
            with closing(connect(str(Path(directory) / "inventory.sqlite3"))) as con:
                ingest_scan(con, "192.168.1.0/24",
                            [{"mac": "02:00:00:00:00:43", "ip": "192.168.1.43"}],
                            email_enabled=True)
                def fail(event):
                    raise OSError("connection lost")
                self.assertTrue(dispatch_one(con, fail))
                self.assertEqual(recent_alerts(con)[0]["email_status"], "UNCERTAIN")
                self.assertFalse(dispatch_one(con, fail))

    def test_desktop_queue_is_independent_and_persistent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "inventory.sqlite3")
            with closing(connect(path)) as con:
                ingest_scan(con, "192.168.1.0/24",
                            [{"mac": "02:00:00:00:00:44", "ip": "192.168.1.44"}],
                            desktop_enabled=True)
                self.assertEqual(recent_alerts(con)[0]["desktop_status"], "PENDING")
                self.assertEqual(recent_alerts(con)[0]["email_status"], "DISABLED")
            with closing(connect(path)) as con:
                submitted = []
                self.assertTrue(dispatch_one(con, submitted.append, channel="desktop"))
                self.assertFalse(dispatch_one(con, submitted.append, channel="desktop"))
                self.assertEqual(len(submitted), 1)
                self.assertEqual(recent_alerts(con)[0]["desktop_status"], "SENT")
                self.assertEqual(recent_alerts(con)[0]["email_status"], "DISABLED")
