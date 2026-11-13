import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timezone

from netguard.inventory import (
    approve_device, connect, ingest_scan, inventory, merge_observations,
    mac_address_kind, normalize_mac, recent_alerts,
)
from netguard.router_snapshot import load_router_snapshot


def arp(ip, mac, name=None):
    return {
        "ip": ip, "mac": mac, "device_name": name,
        "name_source": "network_lookup" if name else None,
        "manufacturer": None, "device_type": None,
        "owner": None, "arp_passes_seen": 2,
    }


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "db.sqlite3")
        self.con = connect(self.path)
        self.network = "192.168.68.0/24"

    def tearDown(self):
        self.con.close()
        self.temp.cleanup()

    def test_device_stays_recorded_after_missed_scan(self):
        ingest_scan(self.con, self.network, [arp("192.168.68.22", "02:00:00:00:00:22")])
        ingest_scan(self.con, self.network, [])
        d = inventory(self.con)[0]
        self.assertEqual(d["observation_state"], "NOT_OBSERVED_LATEST_SCAN")
        self.assertEqual(d["last_ip"], "192.168.68.22")
        self.assertEqual(d["trust_status"], "UNKNOWN")

    def test_first_seen_alert_only_once(self):
        a = arp("192.168.68.22", "02:00:00:00:00:22")
        ingest_scan(self.con, self.network, [a])
        ingest_scan(self.con, self.network, [a])
        self.assertEqual(len(recent_alerts(self.con)), 1)

    def test_ip_change_does_not_create_new_mac_alert(self):
        mac = "02:00:00:00:00:22"
        ingest_scan(self.con, self.network, [arp("192.168.68.22", mac)])
        ingest_scan(self.con, self.network, [arp("192.168.68.33", mac)])
        self.assertEqual(inventory(self.con)[0]["last_ip"], "192.168.68.33")
        self.assertEqual(len(recent_alerts(self.con)), 1)

    def test_approve_persists_despite_future_scans(self):
        mac = "02:00:00:00:00:22"
        ingest_scan(self.con, self.network, [arp("192.168.68.22", mac)])
        approve_device(self.con, mac, name="Office PC", owner="Team",
                       verification_mode="OFF", confirmed_mac=True,
                       confirmed_reconnected=True, reviewed_by="admin")
        ingest_scan(self.con, self.network, [arp("192.168.68.22", mac, "temporary-name")])
        d = inventory(self.con)[0]
        self.assertEqual(d["trust_status"], "TRUSTED")
        self.assertEqual(d["name"], "Office PC")
        self.assertEqual(d["owner"], "Team")
        self.assertEqual(len(recent_alerts(self.con)), 1)

    def test_approval_requires_manual_mac_checks_and_policy(self):
        mac = "02:00:00:00:00:39"
        ingest_scan(self.con, self.network, [arp("192.168.68.39", mac)])
        with self.assertRaisesRegex(ValueError, "Private/Random MAC"):
            approve_device(self.con, mac)
        with self.assertRaisesRegex(ValueError, "requires Private/Random MAC"):
            approve_device(self.con, mac, verification_mode="FIXED",
                           confirmed_mac=True, confirmed_reconnected=True)
        with self.assertRaisesRegex(ValueError, "Verify the MAC"):
            approve_device(self.con, mac, verification_mode="OFF")
        self.assertEqual(inventory(self.con)[0]["trust_status"], "UNKNOWN")
        approve_device(self.con, mac, verification_mode="FIXED",
                       trust_policy="OFF_OR_FIXED", confirmed_mac=True,
                       confirmed_reconnected=True, reviewed_by="admin")
        device = inventory(self.con)[0]
        self.assertEqual(device["trust_status"], "TRUSTED")
        self.assertEqual(device["verification_mode"], "FIXED")
        self.assertEqual(device["verified_by"], "admin")
        self.assertIsNotNone(device["verified_at_utc"])

    def test_old_trust_is_not_silently_verified_by_upgrade(self):
        mac = "02:00:00:00:00:39"
        ingest_scan(self.con, self.network, [arp("192.168.68.39", mac)])
        with self.con:
            self.con.execute("UPDATE devices SET trust_status='TRUSTED' WHERE mac=?", (mac,))
        self.con.close()
        self.con = connect(self.path)
        device = inventory(self.con)[0]
        self.assertEqual(device["trust_status"], "UNKNOWN")
        self.assertTrue(device["legacy_trust"])
        self.assertIsNone(device["verified_at_utc"])

    def test_mac_locally_administered_bit_is_only_a_hint(self):
        self.assertEqual(mac_address_kind("8a:6c:fd:f1:fc:84"),
                         "LOCALLY_ADMINISTERED_POSSIBLE_PRIVATE")
        self.assertEqual(mac_address_kind("10:68:38:54:d5:bc"),
                         "UNIVERSAL_OR_VENDOR_ASSIGNED")
        self.assertEqual(mac_address_kind("01:00:5e:00:00:01"),
                         "GROUP_OR_MULTICAST")

    def test_router_name_has_provenance(self):
        mac = "02:00:00:00:00:22"
        observed = merge_observations(
            [arp("192.168.68.22", mac)], [{"ip": "192.168.68.22", "mac": mac, "name": "Router Client"}]
        )
        self.assertEqual(observed[0]["detected_name"], "Router Client")
        self.assertEqual(observed[0]["detected_name_source"], "router_snapshot")
        self.assertEqual(observed[0]["evidence"], "ARP+ROUTER_SNAPSHOT")

    def test_router_only_client_is_retained(self):
        mac = "02:00:00:00:00:24"
        ingest_scan(self.con, self.network, [], [{"ip": "192.168.68.24", "mac": mac, "name": "Phone"}])
        self.assertEqual(inventory(self.con)[0]["name"], "Phone")
        self.assertEqual(inventory(self.con)[0]["last_evidence"], "ROUTER_SNAPSHOT")

    def test_reject_observation_outside_subnet(self):
        with self.assertRaises(ValueError):
            ingest_scan(self.con, self.network, [arp("192.168.3.22", "02:00:00:00:00:22")])

    def test_reject_bad_mac(self):
        with self.assertRaises(ValueError):
            normalize_mac("invalid")

    def test_valid_router_snapshot_with_explicit_connected(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "clients.json"
            f.write_text(json.dumps({
                "captured_at_utc": datetime.now(timezone.utc).isoformat(),
                "clients": [
                    {"ip": "192.168.68.33", "mac": "02:00:00:00:00:33", "name": "Phone", "connected": True},
                    {"ip": "192.168.68.44", "mac": "02:00:00:00:00:44", "name": "Gone", "connected": False}
                ]
            }))
            items = load_router_snapshot(str(f), self.network)
            self.assertEqual(len(items), 1)

    def test_stale_snapshot_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "clients.json"
            f.write_text('{"captured_at_utc":"2020-01-01T00:00:00Z","clients":[]}')
            with self.assertRaises(ValueError):
                load_router_snapshot(str(f), self.network)


if __name__ == "__main__":
    unittest.main()
