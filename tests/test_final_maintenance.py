"""Regression coverage for final release maintenance and identity safety."""
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from netguard.inventory import connect, ingest_scan, inventory
from netguard.network_identity import verify_identity
from netguard.local_maintenance import backup, restore, prune
from netguard.security_events import state

class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "router_1.sqlite3"
        self.network = "192.168.68.0/24"
        self.mac = "02:00:00:00:00:22"

    def test_workspace_lock_blocks_concurrent_restore(self):
        from netguard.workspace_lock import workspace_lock
        with workspace_lock(self.path.parent):
            with self.assertRaises(RuntimeError):
                with workspace_lock(self.path.parent):
                    self.fail("Concurrent access was not blocked")
        with workspace_lock(self.path.parent):
            pass

    def test_identity_rejects_wrong_or_missing_gateway(self):
        with closing(connect(str(self.path))) as con:
            verify_identity(con, "192.168.68.1", {"00:11:22:33:44:55"})
            for candidates in (set(), {"00:11:22:33:44:66"}, {"00:11:22:33:44:55","00:11:22:33:44:66"}):
                with self.assertRaises(ValueError):
                    verify_identity(con,"192.168.68.1",candidates)
            with self.assertRaises(ValueError):
                verify_identity(con,"192.168.68.2",{"00:11:22:33:44:55"})
            self.assertEqual(state(con,"identity-gateway-mac"),"00:11:22:33:44:55")

    def test_backup_restore_and_reject_other_profile(self):
        with closing(connect(str(self.path))) as con:
            ingest_scan(con,self.network,[{"ip":"192.168.68.22","mac":self.mac}])
        saved = backup(self.path)
        with closing(connect(str(self.path))) as con:
            ingest_scan(con,self.network,[{"ip":"192.168.68.23","mac":"02:00:00:00:00:23"}])
        safety = restore(self.path,saved.name)
        self.assertTrue(safety.is_file())
        with closing(connect(str(self.path))) as con:
            self.assertEqual(len(inventory(con)),1)
        with self.assertRaises(ValueError):
            restore(self.path.with_name("router_2.sqlite3"),saved.name)
        with self.assertRaises(ValueError):
            restore(self.path,"../"+saved.name)

    def test_retention_preserves_first_latest_and_alert_evidence(self):
        with closing(connect(str(self.path))) as con:
            for day in range(1,5):
                with patch("netguard.inventory.utc_now",return_value=f"2020-01-01T00:0{day}:00+00:00"):
                    ingest_scan(con,self.network,[{"ip":"192.168.68.22","mac":self.mac}])
        saved, scans, observations = prune(self.path)
        self.assertTrue(saved.is_file())
        self.assertGreater(scans,0)
        self.assertGreater(observations,0)
        with closing(connect(str(self.path))) as con:
            self.assertEqual(len(inventory(con)),1)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM scans").fetchone()[0],4-scans)
            self.assertIsNone(con.execute("PRAGMA foreign_key_check").fetchone())
            self.assertGreaterEqual(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],1)
        with self.assertRaises(ValueError):
            prune(self.path,30)
