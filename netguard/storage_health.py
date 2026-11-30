"""Read-only local storage diagnostics; never removes evidence."""
from pathlib import Path
import shutil


def storage_health(con, path):
    path = Path(path)
    size = 0
    for part in (path, Path(str(path)+"-wal"), Path(str(path)+"-shm")):
        try:
            size += part.stat().st_size
        except FileNotFoundError:
            pass  # WAL sidecars may disappear after a concurrent checkpoint.
    pages = con.execute("PRAGMA page_count").fetchone()[0]
    free_pages = con.execute("PRAGMA freelist_count").fetchone()[0]
    page_size = con.execute("PRAGMA page_size").fetchone()[0]
    available = shutil.disk_usage(path.parent).free
    return {
        "size_mib": round(size / 1048576, 2),
        "reusable_mib": round(free_pages * page_size / 1048576, 2),
        "database_mib": round(pages * page_size / 1048576, 2),
        "disk_free_mib": round(available / 1048576, 2),
        "low_space": available < 256 * 1048576,
        "scans": con.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
        "observations": con.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
        "events": con.execute("SELECT (SELECT COUNT(*) FROM alerts)+(SELECT COUNT(*) FROM network_events)").fetchone()[0],
    }
