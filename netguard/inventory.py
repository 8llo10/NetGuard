"""Persistent evidence-based device inventory for an authorized local network.

ARP replies are observations, NOT a complete connected-client list.
Never change a device to Offline merely because one scan missed it.
"""
from __future__ import annotations

import ipaddress
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAC_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def normalize_mac(value: str) -> str:
    value = value.replace("-", ":").strip().lower()
    if not MAC_PATTERN.fullmatch(value):
        raise ValueError("MAC must have six hex byte pairs, e.g. 00:11:22:33:44:55.")
    return value


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str) -> sqlite3.Connection:
    location = Path(path)
    location.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(location), timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    con.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            last_ip TEXT NOT NULL,
            detected_name TEXT,
            detected_name_source TEXT,
            custom_name TEXT,
            manufacturer TEXT,
            estimated_type TEXT,
            owner TEXT,
            trust_status TEXT NOT NULL DEFAULT 'UNKNOWN'
                CHECK (trust_status IN ('UNKNOWN','TRUSTED')),
            first_seen_utc TEXT NOT NULL,
            last_seen_utc TEXT NOT NULL,
            last_seen_scan_id INTEGER NOT NULL,
            last_evidence TEXT NOT NULL,
            last_arp_passes_seen INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanned_at_utc TEXT NOT NULL,
            network TEXT NOT NULL,
            arp_sweeps INTEGER NOT NULL,
            arp_count INTEGER NOT NULL,
            router_snapshot_count INTEGER NOT NULL,
            observed_count INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id),
            mac TEXT NOT NULL REFERENCES devices(mac),
            ip TEXT NOT NULL,
            evidence TEXT NOT NULL,
            observed_at_utc TEXT NOT NULL,
            UNIQUE(scan_id,mac)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id),
            mac TEXT NOT NULL REFERENCES devices(mac),
            event_type TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            details TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_scan_id);
        CREATE INDEX IF NOT EXISTS idx_alerts_event ON alerts(event_type,created_at_utc);
    """)
    return con


def merge_observations(
    arp: list[dict[str, Any]], router: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Merge only actual scan replies + explicitly online router snapshot records."""
    found: dict[str, dict[str, Any]] = {}
    for item in arp:
        mac = normalize_mac(str(item["mac"]))
        found[mac] = {
            **item, "mac": mac, "evidence": "ARP",
            "arp_passes_seen": item.get("arp_passes_seen", 1),
            "detected_name": item.get("device_name") or item.get("hostname"),
            "detected_name_source": item.get("name_source"),
        }
    for item in router:
        mac = normalize_mac(str(item["mac"]))
        if mac in found:
            current = found[mac]
            current["evidence"] = "ARP+ROUTER_SNAPSHOT"
            if item.get("name"):
                current["detected_name"] = item["name"]
                current["detected_name_source"] = "router_snapshot"
        else:
            found[mac] = {
                "ip": item["ip"], "mac": mac,
                "detected_name": item.get("name"),
                "detected_name_source": "router_snapshot" if item.get("name") else None,
                "device_type": None, "manufacturer": None, "owner": None,
                "name_source": None, "arp_passes_seen": 0, "evidence": "ROUTER_SNAPSHOT",
            }
    return sorted(found.values(), key=lambda x: ipaddress.IPv4Address(str(x["ip"])))


def ingest_scan(
    con: sqlite3.Connection,
    network: str,
    arp: list[dict[str, Any]],
    router: list[dict[str, Any]] | None = None,
    passes: int = 3,
) -> tuple[int, list[dict[str, Any]]]:
    """Persist scan + events atomically. Only first-ever UNKNOWN MAC raises alert."""
    router = router or []
    network_obj = ipaddress.IPv4Network(network, strict=True)
    records = merge_observations(arp, router)
    for item in records:
        if ipaddress.IPv4Address(str(item["ip"])) not in network_obj:
            raise ValueError(f"Observation outside approved subnet: {item['ip']}")
    stamp = utc_now()
    with con:
        scan_id = con.execute(
            """INSERT INTO scans
            (scanned_at_utc,network,arp_sweeps,arp_count,router_snapshot_count,observed_count)
            VALUES (?,?,?,?,?,?)""",
            (stamp, network, passes, len(arp), len(router), len(records)),
        ).lastrowid
        for item in records:
            mac = item["mac"]
            detected_name = item.get("detected_name")
            source = item.get("detected_name_source")
            if source == "manual":
                custom_name = detected_name
                detected_name = None
            else:
                custom_name = None
            saved = con.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
            if saved is None:
                con.execute(
                    """INSERT INTO devices
                    (mac,last_ip,detected_name,detected_name_source,custom_name,
                     manufacturer,estimated_type,owner,trust_status,first_seen_utc,
                     last_seen_utc,last_seen_scan_id,last_evidence,last_arp_passes_seen)
                    VALUES (?,?,?,?,?,?,?,?,'UNKNOWN',?,?,?,?,?)""",
                    (
                        mac,item["ip"],detected_name,source,custom_name,
                        item.get("manufacturer"),item.get("device_type"),item.get("owner"),
                        stamp,stamp,scan_id,item["evidence"],item.get("arp_passes_seen",0),
                    ),
                )
                con.execute(
                    """INSERT INTO alerts (scan_id,mac,event_type,created_at_utc,details)
                    VALUES (?,?,'NEW_UNKNOWN_DEVICE',?,?)""",
                    (scan_id,mac,stamp,"Previously unseen MAC; requires admin review"),
                )
            else:
                con.execute(
                    """UPDATE devices SET
                    last_ip=?,
                    detected_name=COALESCE(?,detected_name),
                    detected_name_source=CASE WHEN ? IS NOT NULL
                        THEN ? ELSE detected_name_source END,
                    custom_name=COALESCE(?,custom_name),
                    manufacturer=COALESCE(?,manufacturer),
                    estimated_type=COALESCE(?,estimated_type),
                    owner=COALESCE(?,owner),
                    last_seen_utc=?,last_seen_scan_id=?,last_evidence=?,
                    last_arp_passes_seen=?
                    WHERE mac=?""",
                    (
                        item["ip"], detected_name, detected_name,source,custom_name,
                        item.get("manufacturer"),item.get("device_type"),item.get("owner"),
                        stamp,scan_id,item["evidence"],item.get("arp_passes_seen",0),mac,
                    ),
                )
            con.execute(
                """INSERT INTO observations (scan_id,mac,ip,evidence,observed_at_utc)
                VALUES (?,?,?,?,?)""",
                (scan_id,mac,item["ip"],item["evidence"],stamp),
            )
    return scan_id, records


def inventory(con: sqlite3.Connection) -> list[dict[str, Any]]:
    latest = con.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    rows = con.execute(
        """SELECT * FROM devices
        ORDER BY trust_status ASC, last_seen_utc DESC, last_ip ASC"""
    ).fetchall()
    output: list[dict[str, Any]] = []
    for row in rows:
        device = dict(row)
        device["name"] = device["custom_name"] or device["detected_name"] or "Unknown"
        device["name_source"] = (
            "admin" if device["custom_name"] else
            (device["detected_name_source"] or "unavailable")
        )
        device["observation_state"] = (
            "OBSERVED_LATEST_SCAN" if device["last_seen_scan_id"] == latest
            else "NOT_OBSERVED_LATEST_SCAN"
        )
        output.append(device)
    return output


def approve_device(
    con: sqlite3.Connection, mac: str, *,
    name: str | None = None, owner: str | None = None,
) -> None:
    mac = normalize_mac(mac)
    if name is not None and not (0 < len(name.strip()) <= 100):
        raise ValueError("Name must be 1–100 characters.")
    if owner is not None and not (0 < len(owner.strip()) <= 100):
        raise ValueError("Owner must be 1–100 characters.")
    with con:
        cur = con.execute(
            """UPDATE devices SET trust_status='TRUSTED',
            custom_name=COALESCE(?,custom_name),
            owner=COALESCE(?,owner)
            WHERE mac=?""",
            (name.strip() if name else None,owner.strip() if owner else None,mac),
        )
    if cur.rowcount != 1:
        raise ValueError("Device not found. Run a scan first.")


def recent_alerts(con: sqlite3.Connection, limit: int = 20) -> list[dict[str, Any]]:
    return [dict(row) for row in con.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    )]
