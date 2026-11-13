"""Data reset removes only network evidence; admin identity remains intact."""
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from netguard.data_reset import clear_current_network, clear_everything
from netguard.inventory import connect, ingest_scan, inventory, recent_alerts, approve_device
from netguard.lab_acceptance import acceptance_report, record_check
from netguard.profiles import active_profile, add_profile, list_profiles, open_profiles
from netguard.web import create_app
from netguard.web.auth import create_admin, verify_user
from netguard.web.services import device_database


class ResetDbTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles_db = self.root / "router_profiles.sqlite3"
        with closing(open_profiles(str(self.profiles_db))) as con:
            add_profile(con, name="Home", vendor="Router", model="X",
                        gateway="192.168.68.1", network="192.168.68.0/24")
            self.home = active_profile(con)

    def tearDown(self):
        self.tmp.cleanup()

    def seed(self, profile, network, ip, mac):
        path = self.root / f"router_{profile['id']}.sqlite3"
        with closing(connect(str(path))) as con:
            scan_id, _ = ingest_scan(con, network, [
                {"ip": ip, "mac": mac, "device_name": "Real lab test record"},
            ])
            record_check(con, check_id="LAB-03", status="PASS",
                         note="Operator tested a real physical device.",
                         scan_id=scan_id, reviewer="admin")
            approve_device(con, mac, verification_mode="OFF",
                           confirmed_mac=True, confirmed_reconnected=True)
        return path

    def test_current_reset_clears_scans_devices_alerts_lab_not_network(self):
        path = self.seed(self.home, "192.168.68.0/24", "192.168.68.22",
                         "02:00:00:00:00:22")
        result = clear_current_network(self.root, self.home)
        self.assertEqual(result, {"devices": 1, "scans": 1, "alerts": 1})
        with closing(connect(str(path))) as con:
            self.assertEqual(inventory(con), [])
            self.assertEqual(recent_alerts(con), [])
            self.assertEqual(acceptance_report(con)["operator_passed"], 0)
            self.assertEqual(acceptance_report(con)["counts"]["scans"], 0)
        with closing(open_profiles(str(self.profiles_db))) as con:
            self.assertEqual(active_profile(con)["name"], "Home")
        # The next actual scan is allowed to rediscover the device.
        with closing(connect(str(path))) as con:
            scan_id, _ = ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.22", "mac": "02:00:00:00:00:22",
            }])
            self.assertEqual(scan_id, 1)
            self.assertEqual(len(inventory(con)), 1)

    def test_reset_removes_authoritative_wifi_stations_and_router_events(self):
        from netguard.wifi_presence import record_hostapd_event, connected_stations, station_events
        path = self.seed(self.home, "192.168.68.0/24", "192.168.68.22",
                         "02:00:00:00:00:22")
        with closing(connect(str(path))) as con:
            record_hostapd_event(con, {
                "mac": "8a:6c:fd:f1:fc:84", "event_type": "CONNECTED",
                "source": "HOSTAPD_LIVE_LOG", "ap_interface": "wlan0",
            })
            self.assertEqual(len(station_events(con)), 1)
            self.assertEqual(len(connected_stations(con)), 1)
        clear_current_network(self.root, self.home)
        with closing(connect(str(path))) as con:
            self.assertEqual(station_events(con), [])
            self.assertEqual(connected_stations(con), [])

    def test_all_reset_clears_multiple_networks_and_orphans(self):
        first = self.seed(self.home, "192.168.68.0/24", "192.168.68.22",
                          "02:00:00:00:00:22")
        with closing(open_profiles(str(self.profiles_db))) as con:
            add_profile(con, name="Hotspot", vendor="Windows", model="Lab",
                        gateway="192.168.137.1", network="192.168.137.0/24")
            other = next(x for x in list_profiles(con) if x["name"] == "Hotspot")
        second = self.seed(other, "192.168.137.0/24", "192.168.137.22",
                           "02:00:00:00:00:23")
        orphan = self.root / "router_999.sqlite3"
        with closing(connect(str(orphan))) as con:
            ingest_scan(con, "10.0.0.0/24", [{
                "ip": "10.0.0.22", "mac": "02:00:00:00:00:24",
            }])
        result = clear_everything(self.root, self.profiles_db)
        self.assertEqual(result["networks"], 2)
        self.assertEqual(result["devices"], 3)
        with closing(open_profiles(str(self.profiles_db))) as con:
            self.assertEqual(list_profiles(con), [])
        for path in (first, second, orphan):
            with closing(connect(str(path))) as con:
                self.assertEqual(inventory(con), [])
                self.assertEqual(acceptance_report(con)["operator_passed"], 0)

    def test_reset_rejects_profile_database_outside_data_dir(self):
        with self.assertRaisesRegex(ValueError, "local NetGuard data directory"):
            clear_everything(self.root, self.root / "other" / "profiles.sqlite3")

    def test_scanner_maintenance_prevents_new_scan(self):
        app = create_app({"TESTING": True, "DATA_DIR": self.root / "runtime"})
        manager = app.extensions["netguard_scan"]
        with manager.maintenance():
            self.assertTrue(manager.state()["reset_in_progress"])
            self.assertFalse(manager.start_scan())
        self.assertFalse(manager.state()["reset_in_progress"])
        self.assertIsNone(manager.state()["last_success_utc"])


class ResetWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app({"TESTING": True, "DATA_DIR": Path(self.tmp.name),
                               "SECRET_KEY": "unit-test-only-secret-key-abcdefghijklmnopqrstuvwxyz"})
        create_admin(self.app.config["AUTH_DB"], "admin", "StrongTestPassword#2026")
        self.client = self.app.test_client()
        self.client.get("/login")
        self.client.post("/login", data={"username": "admin", "password": "StrongTestPassword#2026",
                                         "_csrf": self.csrf()}, follow_redirects=True)

    def tearDown(self):
        self.tmp.cleanup()

    def csrf(self):
        with self.client.session_transaction() as session:
            return session.get("_csrf")

    def configure(self, name, network, gateway):
        response = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "add", "name": name, "vendor": "Lab",
            "gateway": gateway, "network": network, "mode": "arp", "authorized": "yes",
        })
        self.assertEqual(response.status_code, 302)

    def reset(self, scope, confirmation, password):
        return self.client.post("/settings/reset", data={
            "_csrf": self.csrf(), "scope": scope, "confirmation": confirmation,
            "password": password,
        }, follow_redirects=True)

    def test_invalid_password_and_confirmation_cannot_erase_data(self):
        self.configure("Home", "192.168.68.0/24", "192.168.68.1")
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [
                {"ip": "192.168.68.27", "mac": "02:00:00:00:00:27"},
            ])
        self.assertEqual(self.client.post("/settings/reset", data={
            "scope": "all", "confirmation": "DELETE ALL",
            "password": "StrongTestPassword#2026",
        }).status_code, 400)
        self.assertIn(b"Type DELETE ALL", self.reset("all", "wrong", "StrongTestPassword#2026").data)
        self.assertIn(b"password is incorrect", self.reset("all", "DELETE ALL", "wrong").data)
        self.assertEqual(self.client.get("/api/status").json["inventory_count"], 1)

    def test_clear_current_keeps_settings_and_login(self):
        self.configure("Home", "192.168.68.0/24", "192.168.68.1")
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [
                {"ip": "192.168.68.27", "mac": "02:00:00:00:00:27"},
            ])
        self.assertIn(b"Cleared 1 devices", self.reset(
            "network", "CLEAR NETWORK", "StrongTestPassword#2026").data)
        self.assertEqual(self.client.get("/api/status").json["inventory_count"], 0)
        self.assertTrue(self.client.get("/api/status").json["monitor_configured"])
        with self.app.app_context():
            self.assertIsNotNone(verify_user("admin", "StrongTestPassword#2026"))

    def test_wipe_all_clears_profiles_and_preserves_admin_account(self):
        self.configure("Home", "192.168.68.0/24", "192.168.68.1")
        self.configure("Lab", "10.20.30.0/24", "10.20.30.1")
        self.assertIn(b"Data management", self.client.get("/settings").data)
        self.assertIn(b"DELETE ALL", self.client.get("/settings").data)
        self.assertIn(b"Removed 2 network profiles", self.reset(
            "all", "DELETE ALL", "StrongTestPassword#2026").data)
        status = self.client.get("/api/status").json
        self.assertIsNone(status["network"])
        self.assertFalse(status["monitor_configured"])
        self.assertEqual(status["inventory_count"], 0)
        with self.app.app_context():
            self.assertIsNotNone(verify_user("admin", "StrongTestPassword#2026"))
        self.assertIn(b"Connect your network", self.client.get("/settings").data)

    def test_reset_requires_login(self):
        self.client.post("/logout", data={"_csrf": self.csrf()})
        self.client.get("/login")
        self.assertEqual(self.client.post("/settings/reset", data={
            "_csrf": self.csrf(), "scope": "all", "confirmation": "DELETE ALL",
            "password": "StrongTestPassword#2026",
        }).status_code, 302)


if __name__ == "__main__":
    unittest.main()
