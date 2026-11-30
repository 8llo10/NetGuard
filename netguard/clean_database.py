"""Generate a clean, runnable SQLite workspace without copying live data."""
from __future__ import annotations

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3

from netguard.inventory import connect
from netguard.profiles import open_profiles
from netguard.web.auth import initialize_auth
from netguard.wifi_presence import ensure_wifi_tables
from netguard.lab_acceptance import acceptance_report


def verify_empty_database(path: Path) -> dict[str, int]:
    """Check every application table, not merely the primary inventory."""
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
        if con.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError(f"Integrity check failed: {path.name}")
        if con.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError(f"Foreign key check failed: {path.name}")
        tables = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        if not tables:
            raise ValueError(f"No application tables: {path.name}")
        counts = {}
        for name in tables:
            quoted = '"' + name.replace('"', '""') + '"'
            counts[name] = con.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
        if any(counts.values()):
            raise ValueError(f"Unexpected data in {path.name}")
        return counts


def create_clean_workspace(output: Path) -> dict[str, dict[str, int]]:
    output = output.resolve()
    # Refuse even an existing empty directory; never reset a live workspace.
    output.mkdir(parents=True, exist_ok=False)
    auth = output / "web_auth.sqlite3"
    profiles = output / "router_profiles.sqlite3"
    inventory = output / "netguard.sqlite3"
    initialize_auth(auth)
    with closing(open_profiles(str(profiles))):
        pass
    with closing(connect(str(inventory))) as con:
        ensure_wifi_tables(con)
        acceptance_report(con)
    report = {p.name: verify_empty_database(p) for p in (auth, profiles, inventory)}
    # No session secret, accounts, network configuration, or scan data shipped.
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New directory only")
    args = parser.parse_args()
    try:
        report = create_clean_workspace(args.output)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"Clean database creation failed: {exc}\n")
    for name, tables in report.items():
        print(f"PASS: {name} | integrity and foreign keys OK | {len(tables)} empty application tables")
    print("No accounts or network data. Create an admin and add a network on first use.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
