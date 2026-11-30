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

    def test_detection_episodes_survive_restart_and_do_not_count_each_scan(self):
        mac = "02:00:00:00:00:22"
        for stamp in ("2026-01-01T00:00:00+00:00", "2026-01-01T00:00:10+00:00",
                      "2026-01-01T00:02:00+00:00"):
            with patch("netguard.inventory.utc_now", return_value=stamp):
                ingest_scan(self.con, self.network, [arp("192.168.68.22", mac)])
        self.assertEqual(inventory(self.con)[0]["detection_episodes"], 2)
        self.con.close()
        self.con = connect(self.path)
        self.assertEqual(inventory(self.con)[0]["detection_episodes"], 2)

    def test_hotspot_rejoins_only_after_two_complete_misses(self):
        mac = "02:00:00:00:00:22"
        client = {"mac": mac, "ip": "192.168.68.22", "evidence": "WINDOWS_HOTSPOT"}
        for windows, complete in (([client], True), ([], True), ([client], True),
                                  ([], False), ([], True), ([], True), ([client], True)):
            ingest_scan(self.con, self.network, [], windows=windows, hotspot_complete=complete)
        self.assertEqual(inventory(self.con)[0]["observed_hotspot_rejoins"], 1)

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

    def test_trusted_identity_is_unique_across_repeated_scans_and_ip_changes(self):
        known = "02:00:00:00:00:45"
        other = "02:00:00:00:00:46"
        ingest_scan(self.con, self.network, [arp("192.168.68.45", known)])
        approve_device(self.con, known, name="Verified Phone",
                       verification_mode="OFF", confirmed_mac=True,
                       confirmed_reconnected=True)
        ingest_scan(self.con, self.network, [
            arp("192.168.68.70", known), arp("192.168.68.46", other)
        ])
        ingest_scan(self.con, self.network, [arp("192.168.68.71", known)])
        devices = inventory(self.con)
        trusted = {d["mac"] for d in devices if d["trust_status"] == "TRUSTED"}
        unknown = {d["mac"] for d in devices if d["trust_status"] == "UNKNOWN"}
        self.assertEqual(len(devices), 2)
        self.assertEqual(trusted, {known})
        self.assertEqual(unknown, {other})
        self.assertFalse(trusted & unknown)
        self.assertEqual(
            next(d for d in devices if d["mac"] == known)["last_ip"],
            "192.168.68.71"
        )
        self.assertEqual(len(recent_alerts(self.con)), 2)

    def test_arp_scan_observations_are_never_called_online_or_offline(self):
        mac = "02:00:00:00:00:47"
        ingest_scan(self.con, self.network, [arp("192.168.68.47", mac)])
        device = inventory(self.con)[0]
        self.assertFalse(device["confirmed_online"])
        self.assertEqual(device["presence_status"], "RECENT_ARP")
        self.assertTrue(device["recently_seen"])
        self.assertIn("not been verified", device["presence_detail"].lower())
        ingest_scan(self.con, self.network, [])
        device = inventory(self.con)[0]
        self.assertFalse(device["confirmed_online"])
        self.assertTrue(device["recently_seen"])
        self.assertEqual(device["presence_status"], "RECENT_ARP")
        with self.con:
            self.con.execute(
                "UPDATE devices SET last_seen_utc=? WHERE mac=?",
                ("2020-01-01T00:00:00+00:00", mac),
            )
        expired = inventory(self.con)[0]
        self.assertFalse(expired["recently_seen"])
        self.assertEqual(expired["presence_status"], "NOT_VERIFIED")
        self.assertIn("does not prove disconnection", expired["presence_detail"].lower())

    def test_router_fresh_join_and_leave_distinguish_real_ap_presence(self):
        from netguard.wifi_presence import record_snapshot, record_hostapd_event
        mac = "8a:6c:fd:f1:fc:84"
        ingest_scan(self.con, self.network, [], [{"mac": mac, "ip": None}])
        record_snapshot(self.con, [
            {"mac": mac, "ip": None, "authenticated": True, "ap_interface": "wlan0"}
        ], baseline=True, subnet=self.network)
        device = inventory(self.con)[0]
        self.assertTrue(device["confirmed_online"])
        self.assertEqual(device["presence_status"], "ROUTER_ASSOCIATED")

        record_hostapd_event(self.con, {
            "mac": mac, "event_type": "DISCONNECTED",
            "source": "HOSTAPD_LIVE_LOG", "ap_interface": "wlan0",
        })
        device = inventory(self.con)[0]
        self.assertFalse(device["confirmed_online"])
        self.assertEqual(device["presence_status"], "ROUTER_DISCONNECTED")
        self.assertEqual(device["trust_status"], "UNKNOWN")

    def test_stale_router_evidence_cannot_assert_current_connection(self):
        from netguard.wifi_presence import record_snapshot
        mac = "8a:6c:fd:f1:fc:84"
        ingest_scan(self.con, self.network, [], [{"mac": mac, "ip": None}])
        record_snapshot(self.con, [{"mac": mac, "ip": None}],
                        baseline=True, subnet=self.network)
        with self.con:
            self.con.execute(
                "UPDATE wifi_stations SET last_seen_utc=?,last_change_utc=? WHERE mac=?",
                ("2020-01-01T00:00:00+00:00", "2020-01-01T00:00:00+00:00", mac)
            )
        device = inventory(self.con)[0]
        self.assertFalse(device["confirmed_online"])
        self.assertNotEqual(device["presence_status"], "ROUTER_ASSOCIATED")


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

    def test_mac_only_ap_station_gets_unknown_alert_and_merges_later_ip(self):
        mac = "8a:6c:fd:f1:fc:84"
        first, observed = ingest_scan(self.con, self.network, [],
                                      [{"ip": None, "mac": mac}])
        self.assertEqual(observed[0]["ip"], None)
        self.assertEqual(observed[0]["evidence"], "ROUTER_SNAPSHOT")
        self.assertEqual(inventory(self.con)[0]["last_ip"], None)
        self.assertEqual(inventory(self.con)[0]["trust_status"], "UNKNOWN")
        self.assertEqual(len(recent_alerts(self.con)), 1)
        row = self.con.execute(
            "SELECT ip,evidence FROM observations WHERE scan_id=?", (first,)
        ).fetchone()
        self.assertIsNone(row["ip"])
        self.assertEqual(row["evidence"], "ROUTER_SNAPSHOT")
        ingest_scan(self.con, self.network, [], [{"ip": None, "mac": mac}])
        self.assertEqual(len(recent_alerts(self.con)), 1)

        with self.assertRaisesRegex(ValueError, "Verify the MAC"):
            approve_device(self.con, mac, verification_mode="OFF")
        approve_device(self.con, mac, name="Verified Lab Phone",
                       verification_mode="OFF", confirmed_mac=True,
                       confirmed_reconnected=True, reviewed_by="admin")
        ingest_scan(self.con, self.network,
                    [arp("192.168.68.42", mac)], [{"ip": None, "mac": mac}])
        device = inventory(self.con)[0]
        self.assertEqual(device["last_ip"], "192.168.68.42")
        self.assertEqual(device["trust_status"], "TRUSTED")
        self.assertEqual(device["name"], "Verified Lab Phone")
        self.assertEqual(len(recent_alerts(self.con)), 1)

        # A missing new IP must not overwrite a real previously observed IP.
        ingest_scan(self.con, self.network, [], [{"ip": None, "mac": mac}])
        self.assertEqual(inventory(self.con)[0]["last_ip"], "192.168.68.42")
        self.assertIsNone(
            self.con.execute(
                "SELECT ip FROM observations ORDER BY id DESC LIMIT 1"
            ).fetchone()["ip"]
        )

    def test_reopen_old_sqlite_schema_keeps_scan_trust_alert_and_foreign_keys(self):
        self.con.close()
        import sqlite3
        legacy = sqlite3.connect(self.path)
        legacy.executescript("""
            PRAGMA user_version=0;
            DROP TABLE IF EXISTS observations;
            DROP TABLE IF EXISTS alerts;
            DROP TABLE IF EXISTS devices;
            DROP TABLE IF EXISTS scans;
            CREATE TABLE devices (
                mac TEXT PRIMARY KEY, last_ip TEXT NOT NULL,
                detected_name TEXT, detected_name_source TEXT,
                custom_name TEXT, manufacturer TEXT, estimated_type TEXT,
                owner TEXT,
                trust_status TEXT NOT NULL DEFAULT 'UNKNOWN'
                  CHECK (trust_status IN ('UNKNOWN','TRUSTED')),
                first_seen_utc TEXT NOT NULL, last_seen_utc TEXT NOT NULL,
                last_seen_scan_id INTEGER NOT NULL,
                last_evidence TEXT NOT NULL,
                last_arp_passes_seen INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at_utc TEXT NOT NULL, network TEXT NOT NULL,
                arp_sweeps INTEGER NOT NULL, arp_count INTEGER NOT NULL,
                router_snapshot_count INTEGER NOT NULL,
                observed_count INTEGER NOT NULL
            );
            CREATE TABLE observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scans(id),
                mac TEXT NOT NULL REFERENCES devices(mac),
                ip TEXT NOT NULL, evidence TEXT NOT NULL,
                observed_at_utc TEXT NOT NULL, UNIQUE(scan_id,mac)
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scans(id),
                mac TEXT NOT NULL REFERENCES devices(mac),
                event_type TEXT NOT NULL,
                created_at_utc TEXT NOT NULL, details TEXT NOT NULL
            );
        """)
        stamp = "2026-11-13T14:00:00+00:00"
        mac = "02:00:00:00:00:33"
        with legacy:
            legacy.execute(
                "INSERT INTO scans VALUES (1, ?, ?, 3, 1, 0, 1)",
                (stamp, self.network)
            )
            legacy.execute(
                """INSERT INTO devices (
                   mac,last_ip,trust_status,first_seen_utc,last_seen_utc,
                   last_seen_scan_id,last_evidence,last_arp_passes_seen
                   ) VALUES (?,?,'TRUSTED',?,?,1,'ARP',2)""",
                (mac, "192.168.68.33", stamp, stamp)
            )
            legacy.execute(
                "INSERT INTO observations VALUES (1,1,?,'192.168.68.33','ARP',?)",
                (mac, stamp)
            )
            legacy.execute(
                "INSERT INTO alerts VALUES (1,1,?,'NEW_UNKNOWN_DEVICE',?,'Legacy')",
                (mac, stamp)
            )
        legacy.close()
        self.con = connect(self.path)
        self.assertEqual(
            self.con.execute("PRAGMA foreign_key_check").fetchall(), []
        )
        self.assertEqual(
            self.con.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 1
        )
        self.assertEqual(
            self.con.execute(
                "SELECT trust_status,last_ip FROM devices WHERE mac=?", (mac,)
            ).fetchone()["trust_status"], "TRUSTED"
        )
        self.assertEqual(len(recent_alerts(self.con)), 1)
        self.assertEqual(
            self.con.execute("SELECT ip FROM observations WHERE id=1").fetchone()[0],
            "192.168.68.33"
        )
        # Old approval without review metadata stays pending re-verification.
        self.assertTrue(inventory(self.con)[0]["legacy_trust"])
        ingest_scan(self.con, self.network, [],
                    [{"mac": "8a:6c:fd:f1:fc:84", "ip": None}])
        self.assertEqual(
            self.con.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
            2
        )
        self.assertEqual(len(recent_alerts(self.con)), 2)
        self.con.close()
        self.con = connect(self.path)
        self.assertEqual(
            self.con.execute("PRAGMA foreign_key_check").fetchall(), []
        )
        self.assertEqual(len(inventory(self.con)), 2)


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
