"""Storage migration and concurrent reader regression tests."""
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from netguard.inventory import connect, ingest_scan
from netguard.storage_health import storage_health


class StorageTests(unittest.TestCase):
    network = "192.168.1.0/24"
    device = {"mac": "02:00:00:00:00:11", "ip": "192.168.1.11"}

    def test_reopen_preserves_inventory_and_schema(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.sqlite3"
            with closing(connect(str(path))) as con:
                ingest_scan(con, self.network, [self.device])
                self.assertEqual(con.execute("PRAGMA journal_mode").fetchone()[0], "wal")
                self.assertGreater(con.execute("PRAGMA user_version").fetchone()[0], 0)
            with closing(connect(str(path))) as con:
                self.assertEqual(con.execute("SELECT COUNT(*) FROM devices").fetchone()[0], 1)
                self.assertEqual(con.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(con.execute("PRAGMA foreign_key_check").fetchall(), [])
                self.assertTrue(con.execute("SELECT name FROM sqlite_master WHERE name='idx_alerts_desktop_queue'").fetchone())

    def test_writer_can_commit_while_reader_has_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "inventory.sqlite3")
            with closing(connect(path)) as reader, closing(connect(path)) as writer:
                reader.execute("BEGIN")
                self.assertEqual(reader.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 0)
                ingest_scan(writer, self.network, [self.device])
                self.assertEqual(reader.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 0)
                reader.rollback()
                self.assertEqual(reader.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 1)

    def test_health_reports_counts_without_deletion(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.sqlite3"
            with closing(connect(str(path))) as con:
                ingest_scan(con, self.network, [self.device])
                ingest_scan(con, self.network, [self.device])
                health = storage_health(con, path)
                self.assertEqual(health["scans"], 2)
                self.assertEqual(health["observations"], 2)
                self.assertEqual(health["events"], 1)
                self.assertGreater(health["size_mib"], 0)
                self.assertEqual(con.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 2)
