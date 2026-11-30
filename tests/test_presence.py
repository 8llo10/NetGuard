"""Presence tests use simulated evidence, never simulated production devices."""
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from netguard.inventory import connect, ingest_scan, inventory


class PresenceTests(unittest.TestCase):
    network = "192.168.137.0/24"
    mac = "02:00:00:00:00:24"

    def test_failed_read_is_not_disconnect_and_two_complete_misses_are(self):
        with tempfile.TemporaryDirectory() as directory, closing(connect(str(Path(directory) / "devices.sqlite3"))) as con:
            clients = [{"mac": self.mac, "ip": "192.168.137.24", "evidence": "WINDOWS_HOTSPOT"}]
            ingest_scan(con, self.network, [], windows=clients, hotspot_complete=True)
            self.assertTrue(inventory(con)[0]["confirmed_online"])
            ingest_scan(con, self.network, [], hotspot_complete=False)
            self.assertTrue(inventory(con)[0]["confirmed_online"])
            ingest_scan(con, self.network, [], hotspot_complete=True)
            self.assertEqual(inventory(con)[0]["presence_label"], "Association awaiting confirmation")
            ingest_scan(con, self.network, [], hotspot_complete=False)
            self.assertEqual(inventory(con)[0]["presence_label"], "Association awaiting confirmation")
            ingest_scan(con, self.network, [], hotspot_complete=True)
            self.assertEqual(inventory(con)[0]["presence_status"], "ROUTER_DISCONNECTED")
            self.assertEqual(len(inventory(con)), 1)
            ingest_scan(con, self.network, [], windows=clients, hotspot_complete=True)
            self.assertTrue(inventory(con)[0]["confirmed_online"])

    def test_old_reports_are_not_replayed(self):
        with tempfile.TemporaryDirectory() as directory, closing(connect(str(Path(directory) / "devices.sqlite3"))) as con:
            capture = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat(timespec="seconds")
            rows = [{"mac": self.mac, "ip": "192.168.137.24", "captured_at_utc": capture}]
            ingest_scan(con, self.network, [], router=rows)
            self.assertEqual(inventory(con)[0]["last_seen_utc"], capture)
            self.assertFalse(inventory(con)[0]["recently_seen"])
            _, result = ingest_scan(con, self.network, [], router=rows)
            self.assertEqual(result, [])
            self.assertEqual(inventory(con)[0]["last_seen_utc"], capture)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 1)

    def test_expired_association_is_unverified_not_disconnected(self):
        with tempfile.TemporaryDirectory() as directory, closing(connect(str(Path(directory) / "devices.sqlite3"))) as con:
            capture = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat(timespec="seconds")
            with patch("netguard.inventory.utc_now", return_value=capture):
                ingest_scan(con, self.network, [], windows=[
                    {"mac": self.mac, "ip": None, "evidence": "WINDOWS_HOTSPOT"}
                ], hotspot_complete=True)
            self.assertEqual(inventory(con)[0]["presence_status"], "NOT_VERIFIED")
            self.assertFalse(inventory(con)[0]["confirmed_online"])

    def test_historical_ip_is_not_reported_as_current(self):
        with tempfile.TemporaryDirectory() as directory, closing(connect(str(Path(directory) / "devices.sqlite3"))) as con:
            ingest_scan(con, self.network, [{"mac":self.mac,"ip":"192.168.137.24"}])
            self.assertTrue(inventory(con)[0]["ip_is_recent"])
            ingest_scan(con, self.network, [], windows=[
                {"mac":self.mac,"ip":None,"evidence":"WINDOWS_HOTSPOT"}
            ], hotspot_complete=True)
            device = inventory(con)[0]
            self.assertEqual(device["last_ip"],"192.168.137.24")
            self.assertIsNone(device["latest_observed_ip"])
            self.assertFalse(device["ip_is_recent"])
