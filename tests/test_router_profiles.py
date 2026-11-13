"""Router switching remains isolated; profiles store no passwords."""
import tempfile
from contextlib import closing
import unittest
from pathlib import Path

from netguard.inventory import connect, ingest_scan, inventory
from netguard.profiles import (
    active_profile, add_profile, checked_router_address,
    edit_profile, inventory_db_for_router, list_profiles, open_profiles,
    select_profile,
)


class RouterProfilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.profiles = open_profiles(str(Path(self.tmp.name) / "profiles.sqlite3"))

    def tearDown(self):
        self.profiles.close()
        self.tmp.cleanup()

    def add(self, name, net="192.168.68.0/24", gateway="192.168.68.1"):
        return add_profile(self.profiles, name=name, vendor="Example", model="R1",
                           network=net, gateway=gateway)

    def test_first_profile_is_active(self):
        self.add("Office")
        self.assertEqual(active_profile(self.profiles)["name"], "Office")

    def test_switch_active_profile(self):
        self.add("Office")
        self.add("Client B", "10.20.30.0/24", "10.20.30.1")
        select_profile(self.profiles, "Client B")
        self.assertEqual(active_profile(self.profiles)["name"], "Client B")
        self.assertEqual(sum(r["active"] for r in list_profiles(self.profiles)), 1)

    def test_routers_use_separate_inventory_databases(self):
        self.add("Office")
        self.add("Client B", "10.20.30.0/24", "10.20.30.1")
        first = active_profile(self.profiles)
        with closing(connect(str(Path(self.tmp.name) / f"router_{first['id']}.sqlite3"))) as db:
            ingest_scan(db, "192.168.68.0/24", [{
                "ip": "192.168.68.119", "mac": "10:68:38:54:d5:bc",
            }])
        select_profile(self.profiles, "Client B")
        second = active_profile(self.profiles)
        with closing(connect(str(Path(self.tmp.name) / f"router_{second['id']}.sqlite3"))) as db:
            self.assertEqual(inventory(db), [])
        self.assertNotEqual(inventory_db_for_router(first), inventory_db_for_router(second))

    def test_snapshot_requires_path(self):
        with self.assertRaises(ValueError):
            add_profile(self.profiles, name="Office", vendor="X", model="R1",
                        gateway="192.168.68.1", network="192.168.68.0/24",
                        mode="snapshot")

    def test_snapshot_mode_can_be_enabled(self):
        self.add("Office")
        edit_profile(self.profiles, "Office", mode="snapshot",
                     snapshot_path="results/client-list.json")
        self.assertEqual(active_profile(self.profiles)["mode"], "snapshot")

    def test_reject_gateway_outside_network(self):
        with self.assertRaises(ValueError):
            checked_router_address("192.168.68.0/24", "192.168.1.1")

    def test_reject_public_subnet(self):
        with self.assertRaises(ValueError):
            checked_router_address("8.8.8.0/24", "8.8.8.1")

    def test_edit_brand_without_changing_identity(self):
        self.add("Office")
        before = active_profile(self.profiles)["id"]
        edit_profile(self.profiles, "Office", vendor="TP-Link", model="Deco")
        after = active_profile(self.profiles)
        self.assertEqual(after["id"], before)
        self.assertEqual(after["vendor"], "TP-Link")

    def test_network_adapter_is_saved_and_edited(self):
        add_profile(self.profiles, name="Hotspot", vendor="Windows", model="Mobile Hotspot",
                    network="192.168.137.0/24", gateway="192.168.137.1",
                    interface="Local Area Connection* 13")
        self.assertEqual(active_profile(self.profiles)["interface"], "Local Area Connection* 13")
        edit_profile(self.profiles, "Hotspot", interface="Wi-Fi")
        self.assertEqual(active_profile(self.profiles)["interface"], "Wi-Fi")

    def test_network_stores_ssid_and_strict_mac_policy(self):
        self.add("Office")
        p = active_profile(self.profiles)
        self.assertEqual(p["trust_policy"], "OFF_ONLY")
        self.assertEqual(p["ssid"], "")
        updated = edit_profile(self.profiles, "Office", ssid="Office-WiFi",
                               trust_policy="OFF_OR_FIXED")
        self.assertEqual(updated["ssid"], "Office-WiFi")
        self.assertEqual(updated["trust_policy"], "OFF_OR_FIXED")
        with self.assertRaisesRegex(ValueError, "Trust policy"):
            edit_profile(self.profiles, "Office", trust_policy="ANYTHING")
        self.assertEqual(active_profile(self.profiles)["trust_policy"], "OFF_OR_FIXED")

    def test_profile_schema_migrates_existing_router_settings(self):
        from netguard.profiles import open_profiles
        import sqlite3
        path = str(Path(self.tmp.name) / "old-profiles.sqlite3")
        with closing(sqlite3.connect(path)) as con:
            con.execute("""CREATE TABLE router_profiles(
              id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE,
              vendor TEXT, model TEXT, gateway TEXT, network TEXT,
              mode TEXT, snapshot_path TEXT, interface TEXT, active INTEGER
            )""")
            con.execute("""INSERT INTO router_profiles(name,vendor,model,gateway,network,mode,active)
                           VALUES('Old', 'Unknown', '', '192.168.68.1', '192.168.68.0/24', 'arp', 1)""")
            con.commit()
        with closing(open_profiles(path)) as con:
            profile = active_profile(con)
            self.assertEqual(profile["ssid"], "")
            self.assertEqual(profile["trust_policy"], "OFF_ONLY")
            self.assertEqual(profile["gateway"], "192.168.68.1")

    def test_openwrt_mode_migrates_legacy_check_and_retains_existing_profile(self):
        import sqlite3
        path = str(Path(self.tmp.name) / "legacy-openwrt.sqlite3")
        with closing(sqlite3.connect(path)) as raw:
            raw.execute("""CREATE TABLE router_profiles(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE, vendor TEXT NOT NULL,
                model TEXT NOT NULL DEFAULT '', gateway TEXT NOT NULL,
                network TEXT NOT NULL,
                mode TEXT NOT NULL CHECK (mode IN ('arp','snapshot')),
                snapshot_path TEXT, interface TEXT,
                ssid TEXT NOT NULL DEFAULT '',
                trust_policy TEXT NOT NULL DEFAULT 'OFF_ONLY',
                active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1))
            )""")
            raw.execute("""INSERT INTO router_profiles
                (name,vendor,model,gateway,network,mode,active)
                VALUES ('Existing Router','Lab','R1','192.168.68.1',
                        '192.168.68.0/24','arp',1)""")
            raw.commit()
        with closing(open_profiles(path)) as con:
            old = active_profile(con)
            self.assertEqual(old["name"], "Existing Router")
            identifier = old["id"]
            edited = edit_profile(
                con, "Existing Router", mode="openwrt_ssh",
                ssh_user="root", ssh_port=2222
            )
            self.assertEqual(edited["id"], identifier)
            self.assertEqual(edited["mode"], "openwrt_ssh")
            self.assertEqual(edited["ssh_port"], 2222)
        with closing(open_profiles(path)) as con:
            self.assertEqual(active_profile(con)["name"], "Existing Router")
            self.assertEqual(active_profile(con)["mode"], "openwrt_ssh")
            self.assertEqual(len(list_profiles(con)), 1)

    def test_rename_keeps_network_identity_and_inventory(self):
        self.add("House")
        original = active_profile(self.profiles)
        after = edit_profile(self.profiles, "House", new_name="Home Wi-Fi")
        self.assertEqual(after["id"], original["id"])
        self.assertEqual(active_profile(self.profiles)["name"], "Home Wi-Fi")

    def test_correct_subnet_before_first_scan(self):
        self.add("Home", "192.168.68.0/24", "192.168.68.1")
        edited = edit_profile(self.profiles, "Home", network="192.168.70.0/24",
                              gateway="192.168.70.1")
        self.assertEqual(edited["network"], "192.168.70.0/24")

    def test_refuses_to_merge_scan_histories_on_subnet_change(self):
        self.add("Home")
        profile = active_profile(self.profiles)
        db_path = str(Path(self.tmp.name) / f"router_{profile['id']}.sqlite3")
        with closing(connect(db_path)) as db:
            ingest_scan(db,"192.168.68.0/24",[{
                "ip":"192.168.68.22","mac":"02:00:00:00:00:22"
            }])
        with self.assertRaisesRegex(ValueError,"already has scan history"):
            edit_profile(self.profiles, "Home", network="192.168.70.0/24",
                         gateway="192.168.70.1")
        self.assertEqual(active_profile(self.profiles)["network"],"192.168.68.0/24")

    def test_snapshot_path_cannot_escape_private_data_directory(self):
        self.add("House")
        with self.assertRaises(ValueError):
            edit_profile(self.profiles, "House", mode="snapshot",
                         snapshot_path="results/../../private-secret.json")

    def test_cannot_select_unknown_router(self):
        with self.assertRaises(ValueError):
            select_profile(self.profiles, "does not exist")


if __name__ == "__main__":
    unittest.main()
