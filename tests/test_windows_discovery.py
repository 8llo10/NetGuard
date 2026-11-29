"""Regression checks for local Windows discovery and source merging."""
import ipaddress
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from netguard.windows_discovery import parse_windows_evidence
from netguard.inventory import connect, ingest_scan, inventory, recent_alerts
from netguard.discovery_policy import ClientScope


class WindowsDiscoveryTests(unittest.TestCase):
    network = ipaddress.IPv4Network("192.168.137.0/24")
    mac = "02:00:00:00:00:24"

    def test_scope_and_sources(self):
        records = parse_windows_evidence({
            "hotspot": True,
            "neighbors": [
                {"ip": "192.168.137.24", "mac": self.mac.replace(":", "-")},
                {"ip": "10.1.0.24", "mac": self.mac},
                {"ip": "192.168.137.255", "mac": self.mac},
                {"ip": "192.168.137.3", "mac": "ff:ff:ff:ff:ff:ff"},
            ],
            "clients": [
                {"mac": self.mac, "hosts": ["phone.local"]},
                {"mac": "02:00:00:00:00:25", "hosts": []},
            ],
        }, self.network)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[1]["ip"], "192.168.137.24")
        self.assertEqual(records[1]["evidence"], "WINDOWS_HOTSPOT")
        self.assertIsNone(records[2]["ip"])

    def test_unverified_hotspot_is_not_ingested(self):
        self.assertEqual(parse_windows_evidence({
            "hotspot": False, "clients": [{"mac": self.mac, "hosts": []}]
        }, self.network), [])

    def test_host_and_gateway_are_excluded(self):
        scope = ClientScope({"192.168.137.1"}, {"02:00:00:00:00:01"})
        self.assertEqual(scope.filter([
            {"ip": "192.168.137.1", "mac": "02:00:00:00:00:02"},
            {"ip": None, "mac": "02:00:00:00:00:01"},
            {"ip": "192.168.137.24", "mac": self.mac},
        ]), [{"ip": "192.168.137.24", "mac": self.mac}])

    def test_merge_and_presence(self):
        with tempfile.TemporaryDirectory() as directory:
            with closing(connect(str(Path(directory) / "inventory.sqlite3"))) as con:
                arp = [{"mac": self.mac, "ip": "192.168.137.24"}]
                windows = [
                    {"mac": self.mac, "ip": "192.168.137.24", "evidence": "WINDOWS_NEIGHBOR"},
                    {"mac": self.mac, "ip": None, "evidence": "WINDOWS_HOTSPOT"},
                ]
                _, merged = ingest_scan(con, str(self.network), arp, windows=windows)
                self.assertEqual(len(merged), 1)
                self.assertEqual(merged[0]["evidence"], "ARP+WINDOWS_NEIGHBOR+WINDOWS_HOTSPOT")
                self.assertEqual(con.execute("SELECT windows_count FROM scans").fetchone()[0], 1)
                self.assertTrue(inventory(con)[0]["confirmed_online"])
                ingest_scan(con, str(self.network), [], windows=windows[:1])
                self.assertFalse(inventory(con)[0]["confirmed_online"])
                self.assertTrue(inventory(con)[0]["recently_seen"])
                ingest_scan(con, str(self.network), [])
                self.assertEqual(len(inventory(con)), 1)
                self.assertEqual(len(recent_alerts(con)), 1)
