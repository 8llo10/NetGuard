"""Persistent, router-sourced Wi-Fi association state and audit events.

OpenWrt hostapd snapshots and live log events are separate from ARP replies.
Only a successfully completed AP snapshot can reconcile connected stations.
Never label disconnect from a failed SSH call or ARP silence.
"""
from __future__ import annotations

import ipaddress
import sqlite3
from datetime import datetime, timezone

from netguard.inventory import normalize_mac


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_wifi_tables(con: sqlite3.Connection) -> None:
    con.executescript("""
        CREATE TABLE IF NOT EXISTS wifi_stations(
          mac TEXT PRIMARY KEY,
          last_ip TEXT,
          ap_interface TEXT NOT NULL DEFAULT '',
          authenticated INTEGER NOT NULL DEFAULT 0,
          associated INTEGER NOT NULL DEFAULT 0,
          first_seen_utc TEXT NOT NULL,
          last_seen_utc TEXT NOT NULL,
          last_change_utc TEXT NOT NULL,
          last_source TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS wifi_events(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          mac TEXT NOT NULL,
          event_type TEXT NOT NULL CHECK (event_type IN ('CONNECTED','DISCONNECTED')),
          source TEXT NOT NULL CHECK (
            source IN ('HOSTAPD_LIVE_LOG','ASSOCIATION_SNAPSHOT_CHANGE')
          ),
          occurred_at_utc TEXT NOT NULL,
          ap_interface TEXT,
          details TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_wifi_events_recent
          ON wifi_events(id DESC);
    """)
    con.commit()


def _record(con, mac: str, event_type: str, source: str, when: str,
            ap_interface: str | None = None) -> None:
    con.execute(
        """INSERT INTO wifi_events(mac,event_type,source,occurred_at_utc,ap_interface,details)
           VALUES (?,?,?,?,?,?)""",
        (mac, event_type, source, when, ap_interface,
         "Router event received by NetGuard"
         if source == "HOSTAPD_LIVE_LOG"
         else "Detected between two successful AP snapshots; exact time unknown"),
    )


def record_snapshot(con: sqlite3.Connection, clients: list[dict], *,
                    baseline: bool, subnet: str) -> dict:
    """Merge a COMPLETE successful router view with its preceding state.

    Initial snapshot after process start creates no invented join/leave events.
    Disconnections discovered via polling are recorded with uncertainty, not
    falsely labelled precise router events.
    """
    ensure_wifi_tables(con)
    current_subnet = ipaddress.IPv4Network(subnet)
    received: dict[str, dict] = {}
    for client in clients:
        mac = normalize_mac(client["mac"])
        if mac in received:
            raise ValueError("Duplicate MAC in normalized router snapshot.")
        ip = client.get("ip")
        if ip is not None:
            ip = str(ipaddress.IPv4Address(ip))
            if ipaddress.IPv4Address(ip) not in current_subnet:
                raise ValueError("Router supplied an out-of-network station IP.")
        iface = str(client.get("ap_interface", ""))
        if len(iface) > 300:
            raise ValueError("Invalid AP interface detail.")
        received[mac] = {
            "ip": ip, "iface": iface,
            "authenticated": bool(client.get("authenticated", False)),
        }
    when = stamp()
    created = disconnected = 0
    with con:
        previous = {row["mac"]: dict(row) for row in con.execute(
            "SELECT * FROM wifi_stations"
        )}
        for mac, client in received.items():
            row = previous.get(mac)
            if row:
                changed = not bool(row["associated"])
                con.execute("""
                    UPDATE wifi_stations SET last_ip=COALESCE(?,last_ip),
                    ap_interface=?, authenticated=?, associated=1,
                    last_seen_utc=?, last_change_utc=CASE WHEN associated=0 THEN ? ELSE last_change_utc END,
                    last_source='HOSTAPD_SNAPSHOT' WHERE mac=?
                """, (client["ip"], client["iface"], int(client["authenticated"]),
                      when, when, mac))
                if changed and not baseline:
                    _record(con, mac, "CONNECTED", "ASSOCIATION_SNAPSHOT_CHANGE",
                            when, client["iface"])
                    created += 1
            else:
                con.execute("""
                    INSERT INTO wifi_stations
                    (mac,last_ip,ap_interface,authenticated,associated,
                     first_seen_utc,last_seen_utc,last_change_utc,last_source)
                    VALUES (?,?,?,?,1,?,?,?,'HOSTAPD_SNAPSHOT')
                """, (mac, client["ip"], client["iface"],
                      int(client["authenticated"]), when, when, when))
                if not baseline:
                    _record(con, mac, "CONNECTED", "ASSOCIATION_SNAPSHOT_CHANGE",
                            when, client["iface"])
                    created += 1
        for mac, row in previous.items():
            if mac in received or not row["associated"]:
                continue
            con.execute("""
                UPDATE wifi_stations SET associated=0,last_change_utc=?,
                last_source='HOSTAPD_SNAPSHOT' WHERE mac=?
            """, (when, mac))
            if not baseline:
                _record(con, mac, "DISCONNECTED", "ASSOCIATION_SNAPSHOT_CHANGE",
                        when, row["ap_interface"])
                disconnected += 1
    return {"associated_count": len(received),
            "new_associations_observed": created,
            "disassociations_observed": disconnected}


def record_hostapd_event(con: sqlite3.Connection, event: dict) -> bool:
    """Record a router-originated event immediately when received.

    An equivalent snapshot-only transition just observed within a short
    interval is upgraded to a real hostapd event instead of duplicated.
    """
    ensure_wifi_tables(con)
    mac = normalize_mac(event["mac"])
    kind = event["event_type"]
    if kind not in ("CONNECTED", "DISCONNECTED"):
        raise ValueError("Unknown AP event type.")
    if event.get("source") != "HOSTAPD_LIVE_LOG":
        raise ValueError("Only router-originated events may be recorded as real-time.")
    iface = event.get("ap_interface") or ""
    if len(iface) > 300:
        raise ValueError("Invalid AP interface.")
    when = stamp()
    connected = kind == "CONNECTED"
    with con:
        previous = con.execute(
            "SELECT associated,last_ip,ap_interface FROM wifi_stations WHERE mac=?",
            (mac,),
        ).fetchone()
        # Ignore repeat log emission when already in target state, except
        # upgrade recent snapshot transition evidence to real hostapd logs.
        if previous and bool(previous["associated"]) == connected:
            recent = con.execute("""
                SELECT id,source,occurred_at_utc FROM wifi_events
                WHERE mac=? AND event_type=? ORDER BY id DESC LIMIT 1
            """, (mac, kind)).fetchone()
            if recent and recent["source"] == "ASSOCIATION_SNAPSHOT_CHANGE":
                from datetime import datetime
                try:
                    elapsed = (datetime.fromisoformat(when) -
                               datetime.fromisoformat(recent["occurred_at_utc"])).total_seconds()
                except ValueError:
                    elapsed = 1000
                if 0 <= elapsed <= 20:
                    con.execute("""
                        UPDATE wifi_events SET source='HOSTAPD_LIVE_LOG',
                        occurred_at_utc=?,ap_interface=?,details=?
                        WHERE id=?
                    """, (when, iface, "Router event received by NetGuard", recent["id"]))
                    con.execute(
                        "UPDATE wifi_stations SET last_source='HOSTAPD_LIVE_LOG' WHERE mac=?",
                        (mac,),
                    )
                    return True
            return False
        if previous:
            con.execute("""
                UPDATE wifi_stations SET associated=?, last_change_utc=?,
                last_source='HOSTAPD_LIVE_LOG',
                ap_interface=CASE WHEN ? <> '' THEN ? ELSE ap_interface END,
                last_seen_utc=CASE WHEN ?=1 THEN ? ELSE last_seen_utc END WHERE mac=?
            """, (int(connected), when, iface, iface, int(connected), when, mac))
        else:
            con.execute("""
                INSERT INTO wifi_stations(mac,last_ip,ap_interface,authenticated,
                 associated,first_seen_utc,last_seen_utc,last_change_utc,last_source)
                VALUES (?,NULL,?,0,?,?,?,?, 'HOSTAPD_LIVE_LOG')
            """, (mac, iface, int(connected), when, when, when))
        _record(con, mac, kind, "HOSTAPD_LIVE_LOG", when, iface or None)
    return True


def connected_stations(con: sqlite3.Connection) -> list[dict]:
    ensure_wifi_tables(con)
    return [dict(x) for x in con.execute("""
        SELECT s.*,d.custom_name,d.detected_name,d.trust_status,
               d.verified_at_utc,d.verification_mode
        FROM wifi_stations s LEFT JOIN devices d ON d.mac=s.mac
        WHERE s.associated=1 ORDER BY s.last_change_utc DESC,s.mac
    """)]


def station_events(con: sqlite3.Connection, limit: int = 50) -> list[dict]:
    ensure_wifi_tables(con)
    return [dict(x) for x in con.execute("""
        SELECT e.*,s.last_ip,s.ap_interface AS current_interface,
               d.custom_name,d.detected_name
        FROM wifi_events e
        LEFT JOIN wifi_stations s ON e.mac=s.mac
        LEFT JOIN devices d ON e.mac=d.mac
        ORDER BY e.id DESC LIMIT ?
    """, (min(max(int(limit), 1), 200),))]


def reset_wifi_evidence(con: sqlite3.Connection) -> None:
    ensure_wifi_tables(con)
    with con:
        con.execute("DELETE FROM wifi_events")
        con.execute("DELETE FROM wifi_stations")
        con.execute("DELETE FROM sqlite_sequence WHERE name='wifi_events'")
