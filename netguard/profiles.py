"""Multi-router configuration: one isolated inventory per active router profile.

Profiles store *metadata* and local paths, never router passwords or tokens.
This does NOT claim a universal router API or an auto-live integration.
"""
from __future__ import annotations

import ipaddress
from contextlib import closing
import sqlite3
import threading
from pathlib import PurePosixPath
from pathlib import Path

from scanner.arp_scan import validate_network

PROFILE_DB = "results/router_profiles.sqlite3"
_PROFILE_SCHEMA_LOCK = threading.RLock()
_PROFILE_SCHEMA_VERSION = 1
MODES = ("arp", "snapshot", "openwrt_ssh")
TRUST_POLICIES = ("OFF_ONLY", "OFF_OR_FIXED")


def open_profiles(path: str = PROFILE_DB) -> sqlite3.Connection:
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(file), timeout=10)
    con.row_factory = sqlite3.Row
    try:
        if con.execute("PRAGMA user_version").fetchone()[0] != _PROFILE_SCHEMA_VERSION:
            with _PROFILE_SCHEMA_LOCK:
                version = con.execute("PRAGMA user_version").fetchone()[0]
                if version > _PROFILE_SCHEMA_VERSION:
                    raise sqlite3.DatabaseError("Profile schema is newer than this NetGuard version.")
                if version < _PROFILE_SCHEMA_VERSION:
                    con.execute("PRAGMA journal_mode=WAL")
                    _initialize_profiles(con)
                    con.execute(f"PRAGMA user_version={_PROFILE_SCHEMA_VERSION}")
                    con.commit()
        return con
    except Exception:
        con.close()
        raise


def _initialize_profiles(con):
    con.executescript("""
        CREATE TABLE IF NOT EXISTS router_profiles (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL UNIQUE,
          vendor TEXT NOT NULL,
          model TEXT NOT NULL DEFAULT '',
          gateway TEXT NOT NULL,
          network TEXT NOT NULL,
          mode TEXT NOT NULL CHECK (mode IN ('arp','snapshot','openwrt_ssh')),
          snapshot_path TEXT,
          interface TEXT,
          ssid TEXT NOT NULL DEFAULT '',
          trust_policy TEXT NOT NULL DEFAULT 'OFF_ONLY',
          ssh_user TEXT NOT NULL DEFAULT 'root',
          ssh_port INTEGER NOT NULL DEFAULT 22,
          active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1))
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_active_router
        ON router_profiles(active) WHERE active=1;
    """)
    # Existing users keep their profiles when this column is added.
    fields = {row[1] for row in con.execute("PRAGMA table_info(router_profiles)")}
    if "interface" not in fields:
        con.execute("ALTER TABLE router_profiles ADD COLUMN interface TEXT")
    if "ssid" not in fields:
        con.execute("ALTER TABLE router_profiles ADD COLUMN ssid TEXT NOT NULL DEFAULT ''")
    if "trust_policy" not in fields:
        con.execute("ALTER TABLE router_profiles ADD COLUMN trust_policy TEXT NOT NULL DEFAULT 'OFF_ONLY'")
    if "ssh_user" not in fields:
        con.execute("ALTER TABLE router_profiles ADD COLUMN ssh_user TEXT NOT NULL DEFAULT 'root'")
    if "ssh_port" not in fields:
        con.execute("ALTER TABLE router_profiles ADD COLUMN ssh_port INTEGER NOT NULL DEFAULT 22")
    # SQLite cannot ALTER a CHECK constraint. Existing installations still
    # reject openwrt_ssh until their profile table is rebuilt safely.
    ddl = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='router_profiles'"
    ).fetchone()[0]
    if "openwrt_ssh" not in ddl:
        con.execute("SAVEPOINT upgrade_router_profiles")
        try:
            con.execute("ALTER TABLE router_profiles RENAME TO router_profiles_legacy")
            con.execute("""
                CREATE TABLE router_profiles(
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  name TEXT NOT NULL UNIQUE,
                  vendor TEXT NOT NULL,
                  model TEXT NOT NULL DEFAULT '',
                  gateway TEXT NOT NULL,
                  network TEXT NOT NULL,
                  mode TEXT NOT NULL CHECK (mode IN ('arp','snapshot','openwrt_ssh')),
                  snapshot_path TEXT,
                  interface TEXT,
                  ssid TEXT NOT NULL DEFAULT '',
                  trust_policy TEXT NOT NULL DEFAULT 'OFF_ONLY',
                  ssh_user TEXT NOT NULL DEFAULT 'root',
                  ssh_port INTEGER NOT NULL DEFAULT 22,
                  active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1))
                )
            """)
            con.execute("""
                INSERT INTO router_profiles(
                  id,name,vendor,model,gateway,network,mode,snapshot_path,
                  interface,ssid,trust_policy,ssh_user,ssh_port,active
                )
                SELECT id,name,vendor,model,gateway,network,mode,snapshot_path,
                  interface,ssid,trust_policy,ssh_user,ssh_port,active
                FROM router_profiles_legacy
            """)
            con.execute("DROP TABLE router_profiles_legacy")
            con.execute("""
                CREATE UNIQUE INDEX one_active_router
                ON router_profiles(active) WHERE active=1
            """)
            con.execute("RELEASE SAVEPOINT upgrade_router_profiles")
        except Exception:
            con.execute("ROLLBACK TO SAVEPOINT upgrade_router_profiles")
            con.execute("RELEASE SAVEPOINT upgrade_router_profiles")
            raise
    con.commit()


def checked_name(value: str) -> str:
    name = value.strip()
    if not 1 <= len(name) <= 80:
        raise ValueError("Router profile name must be 1–80 characters.")
    return name


def checked_text(value: str, label: str) -> str:
    value = value.strip()
    if len(value) > 100:
        raise ValueError(f"{label} is too long (max 100 characters).")
    return value


def checked_router_address(network: str, gateway: str) -> tuple[str, str]:
    subnet = validate_network(network)
    try:
        address = ipaddress.IPv4Address(gateway)
    except ipaddress.AddressValueError as exc:
        raise ValueError("Enter a valid router IPv4 gateway.") from exc
    if address not in subnet or address == subnet.network_address or address == subnet.broadcast_address:
        raise ValueError("Gateway must be a usable IPv4 address in the router's approved subnet.")
    return str(subnet), str(address)


def checked_mode(mode: str, snapshot_path: str | None) -> tuple[str, str | None]:
    if mode not in MODES:
        raise ValueError("Connector mode must be arp, snapshot or openwrt_ssh.")
    if mode == "snapshot" and not snapshot_path:
        raise ValueError("Snapshot mode requires --snapshot-path.")
    if snapshot_path:
        portable = snapshot_path.replace("\\", "/")
        parts = PurePosixPath(portable).parts
        if not parts or parts[0] != "results" or len(parts) < 2 or ".." in parts or "." in parts:
            raise ValueError("Snapshot paths must stay inside the private results/ directory.")
    return mode, snapshot_path


def checked_trust_policy(policy: str) -> str:
    if policy not in TRUST_POLICIES:
        raise ValueError("Trust policy must be OFF_ONLY or OFF_OR_FIXED.")
    return policy


def checked_ssh(user: str, port: int | str) -> tuple[str, int]:
    from netguard.openwrt import USERNAME
    if not USERNAME.fullmatch(user):
        raise ValueError("SSH user must be 1–32 safe characters.")
    try:
        port = int(port)
    except (ValueError, TypeError) as exc:
        raise ValueError("SSH port must be 1–65535.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("SSH port must be 1–65535.")
    return user, port


def add_profile(
    con: sqlite3.Connection, *, name: str, vendor: str,
    model: str, gateway: str, network: str,
    mode: str = "arp", snapshot_path: str | None = None,
    interface: str | None = None, ssid: str = "",
    trust_policy: str = "OFF_ONLY",
    ssh_user: str = "root", ssh_port: int = 22,
) -> int:
    name = checked_name(name)
    vendor = checked_text(vendor, "Vendor")
    model = checked_text(model, "Model")
    network, gateway = checked_router_address(network, gateway)
    mode, snapshot_path = checked_mode(mode, snapshot_path)
    interface = checked_text(interface, "Network adapter") if interface else None
    ssid = checked_text(ssid, "Wi-Fi name (SSID)")
    trust_policy = checked_trust_policy(trust_policy)
    ssh_user, ssh_port = checked_ssh(ssh_user, ssh_port)
    with con:
        active_exists = con.execute(
            "SELECT 1 FROM router_profiles WHERE active=1"
        ).fetchone() is not None
        cur = con.execute("""
            INSERT INTO router_profiles
            (name,vendor,model,gateway,network,mode,snapshot_path,interface,ssid,trust_policy,ssh_user,ssh_port,active)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (name, vendor, model, gateway, network, mode, snapshot_path,interface,
              ssid, trust_policy, ssh_user, ssh_port, 0 if active_exists else 1))
    return cur.lastrowid


def list_profiles(con: sqlite3.Connection) -> list[dict]:
    return [dict(row) for row in con.execute(
        "SELECT * FROM router_profiles ORDER BY active DESC,id ASC"
    )]


def active_profile(con: sqlite3.Connection) -> dict | None:
    row = con.execute("SELECT * FROM router_profiles WHERE active=1").fetchone()
    return dict(row) if row is not None else None


def select_profile(con: sqlite3.Connection, name: str) -> dict:
    row = con.execute(
        "SELECT * FROM router_profiles WHERE name=?", (checked_name(name),)
    ).fetchone()
    if row is None:
        raise ValueError("No such router profile.")
    # Index permits at most one active row. Deactivate before selecting.
    with con:
        con.execute("UPDATE router_profiles SET active=0 WHERE active=1")
        con.execute("UPDATE router_profiles SET active=1 WHERE id=?", (row["id"],))
    selected = active_profile(con)
    assert selected is not None
    return selected


def edit_profile(
    con: sqlite3.Connection, name: str, *,
    vendor: str | None = None, model: str | None = None,
    gateway: str | None = None, mode: str | None = None,
    snapshot_path: str | None = None,
    interface: str | None = None,
    new_name: str | None = None,
    network: str | None = None,
    ssid: str | None = None,
    trust_policy: str | None = None,
    ssh_user: str | None = None, ssh_port: int | str | None = None,
) -> dict:
    row = con.execute(
        "SELECT * FROM router_profiles WHERE name=?", (checked_name(name),)
    ).fetchone()
    if row is None:
        raise ValueError("No such router profile.")
    profile = dict(row)
    next_mode = mode if mode is not None else profile["mode"]
    next_path = snapshot_path if snapshot_path is not None else profile["snapshot_path"]
    next_mode, next_path = checked_mode(next_mode, next_path)
    next_gateway = gateway if gateway is not None else profile["gateway"]
    next_network, next_gateway = checked_router_address(
        network if network is not None else profile["network"], next_gateway
    )
    if next_network != profile["network"] or next_gateway != profile["gateway"]:
        # A profile ID owns one network's evidence. It is safe to correct a
        # typo before its first scan, never to merge two unrelated subnets.
        db_file = con.execute("PRAGMA database_list").fetchone()[2]
        if not db_file:
            raise ValueError("Cannot move a network profile without a database path.")
        inventory_path = Path(db_file).parent / f"router_{profile['id']}.sqlite3"
        if inventory_path.exists():
            with closing(sqlite3.connect(str(inventory_path))) as history_db:
                try:
                    has_history = history_db.execute("SELECT 1 FROM scans LIMIT 1").fetchone()
                except sqlite3.OperationalError:
                    has_history = None
            if has_history:
                raise ValueError(
                    "This profile already has scan history. Add a new profile "
                    "for a different subnet or gateway so existing device evidence stays separate."
                )
    next_ssh_user, next_ssh_port = checked_ssh(
        ssh_user if ssh_user is not None else profile["ssh_user"],
        ssh_port if ssh_port is not None else profile["ssh_port"],
    )
    with con:
        con.execute("""
            UPDATE router_profiles SET name=?,vendor=?,model=?,gateway=?,network=?,
            mode=?,snapshot_path=?,interface=?,ssid=?,trust_policy=?,ssh_user=?,ssh_port=? WHERE id=?
        """, (
            checked_name(new_name) if new_name is not None else profile["name"],
            checked_text(vendor, "Vendor") if vendor is not None else profile["vendor"],
            checked_text(model, "Model") if model is not None else profile["model"],
            next_gateway, next_network, next_mode, next_path,
            checked_text(interface, "Network adapter") if interface is not None else profile["interface"],
            checked_text(ssid, "Wi-Fi name (SSID)") if ssid is not None else profile["ssid"],
            checked_trust_policy(trust_policy) if trust_policy is not None else profile["trust_policy"],
            next_ssh_user, next_ssh_port, profile["id"],
        ))
    return dict(con.execute(
        "SELECT * FROM router_profiles WHERE id=?", (profile["id"],)
    ).fetchone())


def inventory_db_for_router(router: dict | None, override: str | None = None) -> str:
    if override:
        return override
    if router:
        return f"results/router_{router['id']}.sqlite3"
    return "results/netguard.sqlite3"
