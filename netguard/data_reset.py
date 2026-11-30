"""Safe, explicitly confirmed reset of NetGuard's local network evidence.

Never removes the administrator account, application secret, source code,
or data outside the configured local NetGuard DATA_DIR.
Run under ScanManager.maintenance() so scanner writes cannot race deletion.
"""
from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from pathlib import Path

from .inventory import connect
from .profiles import list_profiles, open_profiles


def clear_inventory(path: Path) -> dict[str, int]:
    """Clear all device evidence including lab operator records, preserve schema."""
    with closing(connect(str(path))) as con:
        counts = {
            "devices": con.execute("SELECT COUNT(*) FROM devices").fetchone()[0],
            "scans": con.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
            "alerts": con.execute("SELECT (SELECT COUNT(*) FROM alerts)+(SELECT COUNT(*) FROM network_events)").fetchone()[0],
        }
        tables = {row["name"] for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        with con:
            # Clear the new direct-router Wi-Fi observations and event history
            # alongside ARP evidence in both reset scopes.
            for table in ("wifi_events", "wifi_stations", "lab_checks",
                          "network_events", "security_state", "hotspot_presence", "alerts", "observations", "devices", "scans"):
                if table in tables:
                    con.execute(f"DELETE FROM {table}")
            con.execute(
                "DELETE FROM sqlite_sequence WHERE name IN ('scans','observations','alerts','wifi_events','network_events')"
            )
    return counts


def clear_current_network(data_dir: Path, profile: dict) -> dict[str, int]:
    """Keep current network settings; new real scans will repopulate evidence."""
    return clear_inventory(data_dir / f"router_{int(profile['id'])}.sqlite3")


def clear_everything(data_dir: Path, profiles_db: Path) -> dict[str, int]:
    """Remove all network profiles, observations and lab history, not admin login.

    Historical/orphaned router inventory files are also erased so old records
    cannot survive when a user has removed a profile in the past.
    """
    data_dir = Path(data_dir).resolve()
    profiles_db = Path(profiles_db).resolve()
    if profiles_db.parent != data_dir:
        raise ValueError("Profile database must belong to the local NetGuard data directory.")
    with closing(open_profiles(str(profiles_db))) as con:
        profiles = list_profiles(con)
        paths = [
            p for p in data_dir.glob("router_*.sqlite3")
            if re.fullmatch(r"router_[0-9]+\.sqlite3", p.name) and p.is_file()
        ]
        fallback = data_dir / "netguard.sqlite3"
        if fallback.is_file():
            paths.append(fallback)
        counts = {"networks": len(profiles), "devices": 0, "scans": 0, "alerts": 0}
        for path in paths:
            if path.is_symlink():
                raise ValueError("Refusing to reset a database symlink.")
            cleared = clear_inventory(path)
            for key, value in cleared.items():
                counts[key] += value
        with con:
            con.execute("DELETE FROM router_profiles")
    # No active network remains, so the continuous monitor has nothing to scan.
    # Empty SQLite schema files are retained for safety; all evidence is deleted.
    return counts
