"""Local per-network SQLite backup, restore and conservative retention."""
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
import sqlite3
import uuid
from netguard.inventory import connect
from netguard.security_events import state

def backup(path):
    path = Path(path)
    directory = path.parent / "backups"
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.resolve().parent != path.parent.resolve() or directory.is_symlink():
        raise ValueError("Backup directory must remain inside the local workspace.")
    dest = directory / (path.stem + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8] + ".sqlite3")
    try:
        with closing(connect(str(path))) as source, closing(sqlite3.connect(str(dest))) as target:
            source.backup(target)
            if target.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Backup integrity check failed.")
        dest.chmod(0o600)
        return dest
    except Exception:
        dest.unlink(missing_ok=True)
        raise

def restore(path, name):
    path = Path(path)
    directory = (path.parent / "backups").resolve()
    if Path(name).name != name or not name.startswith(path.stem + "-") or not name.endswith(".sqlite3"):
        raise ValueError("Choose a backup belonging to this network.")
    source_path = (directory / name).resolve()
    if source_path.parent != directory or not source_path.is_file():
        raise ValueError("Backup not found.")
    if not path.is_file():
        raise ValueError("The selected network has no existing database.")
    with closing(sqlite3.connect(source_path.as_uri()+"?mode=ro", uri=True)) as source, closing(connect(str(path))) as target:
        if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or source.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Backup integrity check failed.")
        if source.execute("PRAGMA user_version").fetchone()[0] != target.execute("PRAGMA user_version").fetchone()[0]:
            raise ValueError("Backup schema differs from the current database.")
        old = state(target,"identity-gateway-mac") or state(target,"gateway-mac")
        new = state(source,"identity-gateway-mac") or state(source,"gateway-mac")
        if old != new:
            raise ValueError("Backup network identity does not match.")
        safety = backup(path)
        source.backup(target)
    return safety

def prune(path, days=90):
    """Keep all alert/lab references, first and latest evidence per device."""
    if days < 90:
        raise ValueError("Minimum retention is 90 days.")
    cutoff = (datetime.now(timezone.utc)-timedelta(days=days)).isoformat()
    saved = backup(path)
    with closing(connect(str(path))) as con:
        with con:
            con.execute("CREATE TEMP TABLE prune_candidates(id INTEGER PRIMARY KEY)")
            lab = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lab_checks'").fetchone()
            extra = " AND id NOT IN (SELECT scan_id FROM lab_checks WHERE scan_id IS NOT NULL)" if lab else ""
            con.execute("""INSERT INTO prune_candidates SELECT id FROM scans WHERE scanned_at_utc < ?
                AND id NOT IN (SELECT scan_id FROM alerts)
                AND id NOT IN (SELECT scan_id FROM network_events WHERE scan_id IS NOT NULL)
                AND id NOT IN (SELECT last_seen_scan_id FROM devices WHERE last_seen_scan_id IS NOT NULL)
                AND id NOT IN (SELECT MIN(scan_id) FROM observations GROUP BY mac)
                AND id != (SELECT MAX(id) FROM scans)""" + extra,(cutoff,))
            observations = con.execute("DELETE FROM observations WHERE scan_id IN (SELECT id FROM prune_candidates)").rowcount
            scans = con.execute("DELETE FROM scans WHERE id IN (SELECT id FROM prune_candidates)").rowcount
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        # VACUUM needs extra disk space; a committed archive remains valid if it fails.
        try:
            con.execute("VACUUM")
        except sqlite3.OperationalError:
            pass
    return saved, scans, observations
