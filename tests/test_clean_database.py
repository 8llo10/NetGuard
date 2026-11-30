"""Release verification of the separate clean database deliverable."""
from contextlib import closing
from pathlib import Path
import tempfile
import unittest

from netguard.clean_database import create_clean_workspace, verify_empty_database
from netguard.inventory import connect, ingest_scan
from netguard.profiles import open_profiles, add_profile
from netguard.web import create_app
from netguard.web.auth import create_admin, verify_user
from netguard.web.services import device_database


class CleanDatabaseTests(unittest.TestCase):
    def test_clean_workspace_boots_and_writes_to_isolated_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "clean"
            report = create_clean_workspace(output)
            self.assertEqual(set(report), {"web_auth.sqlite3", "router_profiles.sqlite3", "netguard.sqlite3"})
            self.assertEqual(set(report["web_auth.sqlite3"]), {"users", "admin_sessions", "admin_audit"})
            self.assertIn("router_profiles", report["router_profiles.sqlite3"])
            self.assertTrue({"devices", "scans", "observations", "alerts", "network_events",
                             "security_state", "hotspot_presence", "wifi_stations", "wifi_events",
                             "lab_checks"}.issubset(report["netguard.sqlite3"]))
            self.assertTrue(all(count == 0 for tables in report.values() for count in tables.values()))
            self.assertFalse((output / ".flask-secret").exists())
            app = create_app({"DATA_DIR": output, "TESTING": True})
            with app.app_context():
                self.assertIsNone(verify_user("admin", "test-only-password"))
                create_admin(app.config["AUTH_DB"], "testadmin", "test-only-password")
                self.assertIsNotNone(verify_user("testadmin", "test-only-password"))
            with closing(open_profiles(str(app.config["PROFILES_DB"]))) as con:
                profile_id = add_profile(con, name="Test network", vendor="", model="",
                                         gateway="192.168.1.1", network="192.168.1.0/24")
            path = device_database(app)
            self.assertEqual(path.name, f"router_{profile_id}.sqlite3")
            with closing(connect(str(path))) as con:
                ingest_scan(con, "192.168.1.0/24",
                            [{"mac": "02:00:00:00:00:11", "ip": "192.168.1.11"}])
            with closing(connect(str(path))) as con:
                self.assertEqual(con.execute("SELECT COUNT(*) FROM devices").fetchone()[0], 1)
                self.assertEqual(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
                self.assertEqual(con.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(con.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertTrue(all(n == 0 for n in verify_empty_database(output / "netguard.sqlite3").values()))
            with self.assertRaises(FileExistsError):
                create_clean_workspace(output)
            with self.assertRaises(ValueError):
                verify_empty_database(output / "web_auth.sqlite3")
