"""Persistent evidence-based device inventory for an authorized local network.

ARP replies are observations, NOT a complete connected-client list.
Never change a device to Offline merely because one scan missed it.
"""
from __future__ import annotations

import ipaddress
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .security_events import initialize as initialize_events, inspect_scan, state, set_state
from .hotspot_presence import ensure as ensure_hotspot, reconcile as reconcile_hotspot, evaluate as evaluate_hotspot

MAC_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
# ARP replies are intermittent. A missed sweep must not remove a recently
# observed device from the operational list. This is NOT online verification.
RECENT_EVIDENCE_SECONDS = 90
UNKNOWN_ARCHIVE_SECONDS = 30 * 86400
_SCHEMA_VERSION = 3
_SCHEMA_LOCK = threading.RLock()


def normalize_mac(value: str) -> str:
    value = value.replace("-", ":").strip().lower()
    if not MAC_PATTERN.fullmatch(value):
        raise ValueError("MAC must have six hex byte pairs, e.g. 00:11:22:33:44:55.")
    return value


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _migrate_nullable_ips(con: sqlite3.Connection) -> None:
    """One-time transactional SQLite migration, retaining original records.

    A router can authoritatively report an associated MAC before it has an IP.
    Older NetGuard databases required an IP on devices and observations; their
    rows and existing foreign keys must survive this schema upgrade.
    """
    changes = []
    for table, column in (("devices", "last_ip"), ("observations", "ip")):
        info = {row["name"]: row for row in con.execute(f"PRAGMA table_info({table})")}
        if info[column]["notnull"]:
            changes.append((table, column))
    if not changes:
        return
    con.commit()
    con.execute("PRAGMA foreign_keys=OFF")
    try:
        with con:
            for table, column in changes:
                original = con.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                    (table,)
                ).fetchone()[0]
                upgrade_name = f"{table}_nullable_ip_upgrade"
                definition = re.sub(
                    rf'^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?'
                    rf'(?:["\x60]?{table}["\x60]?)\s*\(',
                    f"CREATE TABLE {upgrade_name} (",
                    original, count=1, flags=re.IGNORECASE
                )
                definition = re.sub(
                    rf'\b{column}\s+TEXT\s+NOT\s+NULL\b',
                    f"{column} TEXT", definition, count=1, flags=re.IGNORECASE
                )
                if definition == original or "TEXT NOT NULL" in definition.split(column, 1)[1][:20]:
                    raise sqlite3.OperationalError(f"Cannot migrate {table}.{column} safely.")
                con.execute(definition)
                con.execute(
                    f'INSERT INTO "{upgrade_name}" SELECT * FROM "{table}"'
                )
                con.execute(f'DROP TABLE "{table}"')
                con.execute(f'ALTER TABLE "{upgrade_name}" RENAME TO "{table}"')
            con.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_scan_id)"
            )
            if con.execute("PRAGMA foreign_key_check").fetchone():
                raise sqlite3.IntegrityError("Inventory migration violates foreign keys.")
    finally:
        con.execute("PRAGMA foreign_keys=ON")


def connect(path: str) -> sqlite3.Connection:
    location = Path(path)
    location.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(location), timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    try:
        # The on-disk schema version avoids repeated DDL and PRAGMA table_info
        # on every status poll. Serialize first-time migration within the app.
        if con.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION:
            with _SCHEMA_LOCK:
                version = con.execute("PRAGMA user_version").fetchone()[0]
                if version > _SCHEMA_VERSION:
                    raise sqlite3.DatabaseError("Inventory schema is newer than this NetGuard version.")
                if version < _SCHEMA_VERSION:
                    con.execute("PRAGMA journal_mode=WAL")
                    _initialize_inventory(con)
                    con.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
                    con.commit()
        con.execute("PRAGMA synchronous=NORMAL")
        return con
    except Exception:
        con.close()
        raise


def _initialize_inventory(con):
    con.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            last_ip TEXT,
            detected_name TEXT,
            detected_name_source TEXT,
            custom_name TEXT,
            manufacturer TEXT,
            estimated_type TEXT,
            owner TEXT,
            verified_at_utc TEXT,
            verification_mode TEXT,
            verified_by TEXT,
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
            windows_count INTEGER NOT NULL DEFAULT 0,
            router_snapshot_count INTEGER NOT NULL,
            observed_count INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id),
            mac TEXT NOT NULL REFERENCES devices(mac),
            ip TEXT,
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
        CREATE INDEX IF NOT EXISTS idx_scans_time ON scans(scanned_at_utc);
        CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_scan_id);
        CREATE INDEX IF NOT EXISTS idx_alerts_mac_time ON alerts(mac,created_at_utc);
        CREATE INDEX IF NOT EXISTS idx_alerts_event ON alerts(event_type,created_at_utc);
    """)
    # Existing databases retain historical observations. Pre-verification
    # approvals are displayed as requiring review, not silently promoted.
    fields = {row[1] for row in con.execute("PRAGMA table_info(devices)")}
    for field in ("verified_at_utc", "verification_mode", "verified_by"):
        if field not in fields:
            con.execute(f"ALTER TABLE devices ADD COLUMN {field} TEXT")
    scan_fields = {row[1] for row in con.execute("PRAGMA table_info(scans)")}
    if "windows_count" not in scan_fields:
        con.execute("ALTER TABLE scans ADD COLUMN windows_count INTEGER NOT NULL DEFAULT 0")
    alert_fields = {row[1] for row in con.execute("PRAGMA table_info(alerts)")}
    for name, definition in (("email_status", "TEXT NOT NULL DEFAULT 'DISABLED'"),
                             ("email_attempts", "INTEGER NOT NULL DEFAULT 0"),
                             ("email_next_utc", "TEXT"), ("email_sent_utc", "TEXT"),
                             ("desktop_status", "TEXT NOT NULL DEFAULT 'DISABLED'"),
                             ("desktop_attempts", "INTEGER NOT NULL DEFAULT 0"),
                             ("desktop_next_utc", "TEXT"), ("desktop_sent_utc", "TEXT")):
        if name not in alert_fields:
            con.execute(f"ALTER TABLE alerts ADD COLUMN {name} {definition}")
    con.commit()
    _migrate_nullable_ips(con)
    initialize_events(con)
    ensure_hotspot(con)
    # Preserve existing observations and derive historical detection episodes once.
    if 'detection_episodes' not in {row[1] for row in con.execute('PRAGMA table_info(devices)')}:
        with con:
            con.execute('ALTER TABLE devices ADD COLUMN detection_episodes INTEGER NOT NULL DEFAULT 1')
            con.execute("""WITH ordered AS (
                SELECT mac, unixepoch(observed_at_utc) AS seen,
                    LAG(unixepoch(observed_at_utc)) OVER (PARTITION BY mac ORDER BY unixepoch(observed_at_utc), id) AS previous
                FROM observations WHERE unixepoch(observed_at_utc) IS NOT NULL
            ), counts AS (
                SELECT mac, SUM(CASE WHEN previous IS NULL OR seen-previous>=? THEN 1 ELSE 0 END) AS n
                FROM ordered GROUP BY mac
            ) UPDATE devices SET detection_episodes=COALESCE((SELECT n FROM counts WHERE counts.mac=devices.mac),1)""", (RECENT_EVIDENCE_SECONDS,))
    for table in ("alerts", "network_events"):
        fields = {row[1] for row in con.execute(f"PRAGMA table_info({table})")}
        for name, definition in (("telegram_status","TEXT NOT NULL DEFAULT 'DISABLED'"), ("telegram_attempts","INTEGER NOT NULL DEFAULT 0"), ("telegram_next_utc","TEXT"), ("telegram_sent_utc","TEXT")):
            if name not in fields:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
        con.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_telegram_queue ON {table}(id) WHERE telegram_status IN ('PENDING','RETRY')")
    # Indexes on the rebuilt tables must be created after nullable-IP migration.
    con.executescript("""
        CREATE INDEX IF NOT EXISTS idx_devices_seen_time ON devices(last_seen_utc);
        CREATE INDEX IF NOT EXISTS idx_observations_mac_time ON observations(mac,observed_at_utc);
        CREATE INDEX IF NOT EXISTS idx_alerts_scan ON alerts(scan_id);
        CREATE INDEX IF NOT EXISTS idx_alerts_mac_id ON alerts(mac,id);
        CREATE INDEX IF NOT EXISTS idx_network_events_key_id ON network_events(event_key,id);
        CREATE INDEX IF NOT EXISTS idx_network_events_scan ON network_events(scan_id);
        CREATE INDEX IF NOT EXISTS idx_alerts_email_queue ON alerts(id) WHERE email_status IN ('PENDING','RETRY');
        CREATE INDEX IF NOT EXISTS idx_alerts_desktop_queue ON alerts(id) WHERE desktop_status IN ('PENDING','RETRY');
        CREATE INDEX IF NOT EXISTS idx_network_email_queue ON network_events(id) WHERE email_status IN ('PENDING','RETRY');
        CREATE INDEX IF NOT EXISTS idx_network_desktop_queue ON network_events(id) WHERE desktop_status IN ('PENDING','RETRY');
    """)
    con.commit()


def mac_address_kind(mac: str) -> str:
    """Locally administered bit is a hint, NOT proof of randomization.

    U/L bit can be set by VM adapters, managed hardware, or private MACs.
    Neither an OUI nor a normal bit proves physical identity.
    """
    first = int(normalize_mac(mac).split(":")[0], 16)
    if first & 1:
        return "GROUP_OR_MULTICAST"
    return "LOCALLY_ADMINISTERED_POSSIBLE_PRIVATE" if first & 2 else "UNIVERSAL_OR_VENDOR_ASSIGNED"


def merge_observations(
    arp: list[dict[str, Any]], router: list[dict[str, Any]],
    windows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Merge only actual scan replies + explicitly online router snapshot records."""
    found: dict[str, dict[str, Any]] = {}
    arp_ips = {}
    for item in arp:
        mac = normalize_mac(str(item["mac"]))
        arp_ips.setdefault(mac, set()).add(item["ip"])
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
                "captured_at_utc": item.get("captured_at_utc"),
            }
    for item in windows or []:
        mac = normalize_mac(str(item["mac"]))
        source = item["evidence"]
        if source not in {"WINDOWS_HOTSPOT", "WINDOWS_NEIGHBOR"}:
            raise ValueError("Unsupported Windows observation source.")
        if mac in found:
            current = found[mac]
            evidence = current["evidence"].split("+")
            if current.get("captured_at_utc") and evidence == ["ROUTER_SNAPSHOT"]:
                # An old imported IP is not a live IP just because the MAC is associated.
                current["ip"] = item["ip"]
                current.pop("captured_at_utc", None)
            if source not in evidence:
                current["evidence"] += "+" + source
            if current["ip"] is None and item["ip"] is not None:
                current["ip"] = item["ip"]
            for key in ("manufacturer", "device_type", "detected_name", "detected_name_source"):
                if not current.get(key) and item.get(key):
                    current[key] = item[key]
        else:
            found[mac] = {"mac": mac, "ip": item["ip"], "evidence": source,
                          "arp_passes_seen": 0, **{key: item.get(key) for key in ("manufacturer", "device_type", "detected_name", "detected_name_source")}}
    # A multi-address MAC can be legitimate. Never silently pick the last reply.
    for mac, addresses in arp_ips.items():
        if len(addresses) > 1:
            found[mac]["ip"] = None
            found[mac]["ip_ambiguous"] = True
    return sorted(
        found.values(),
        key=lambda x: (x["ip"] is None, ipaddress.IPv4Address(x["ip"]) if x["ip"] else 0),
    )


def ingest_scan(
    con: sqlite3.Connection,
    network: str,
    arp: list[dict[str, Any]],
    router: list[dict[str, Any]] | None = None,
    passes: int = 3,
    *, windows: list[dict[str, Any]] | None = None,
    email_enabled: bool = False, desktop_enabled: bool = False, telegram_enabled: bool = False, reminder_seconds: int = 86400,
    gateway_observation=None, hotspot_complete=False,
) -> tuple[int, list[dict[str, Any]]]:
    """Persist observations and rate-limited unknown-device events atomically."""
    if reminder_seconds < 300:
        raise ValueError("Reminder interval must be at least five minutes.")
    router = router or []
    network_obj = ipaddress.IPv4Network(network, strict=True)
    # Imported snapshots can be replayed by the monitor; only ingest a newer capture.
    captured = [item["captured_at_utc"] for item in router if item.get("captured_at_utc")]
    if captured:
        latest_capture = max(captured)
        previous_capture = state(con, "imported-snapshot-capture")
        if previous_capture and latest_capture <= previous_capture:
            router = [item for item in router if not item.get("captured_at_utc")]
    records = merge_observations(arp, router, windows)
    for item in [*arp, *router, *(windows or []), *records]:
        if item["ip"] is not None and ipaddress.IPv4Address(str(item["ip"])) not in network_obj:
            raise ValueError(f"Observation outside approved subnet: {item['ip']}")
    stamp = utc_now()
    with con:
        scan_id = con.execute(
            """INSERT INTO scans
            (scanned_at_utc,network,arp_sweeps,arp_count,router_snapshot_count,observed_count,windows_count)
            VALUES (?,?,?,?,?,?,?)""",
            (stamp, network, passes, len(arp), len(router), len(records),
             len({item["mac"] for item in windows or []})),
        ).lastrowid
        if captured and (not previous_capture or latest_capture > previous_capture):
            set_state(con, "imported-snapshot-capture", latest_capture)
        if hotspot_complete:
            reconcile_hotspot(con, windows or [], stamp)
        inspect_scan(con, network, stamp, scan_id, records, desktop=desktop_enabled,
                     email=email_enabled, cooldown=reminder_seconds, gateway=gateway_observation,
                     arp_pairs=arp, telegram=telegram_enabled)
        for item in records:
            mac = item["mac"]
            observed_at = item.get("captured_at_utc") if item["evidence"] == "ROUTER_SNAPSHOT" else None
            observed_at = observed_at or stamp
            detected_name = item.get("detected_name")
            source = item.get("detected_name_source")
            if source == "manual":
                custom_name = detected_name
                detected_name = None
            else:
                custom_name = None
            saved = con.execute("SELECT mac, trust_status, last_seen_utc FROM devices WHERE mac=?", (mac,)).fetchone()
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
                        observed_at,observed_at,scan_id,item["evidence"],item.get("arp_passes_seen",0),
                    ),
                )
                con.execute(
                    """INSERT INTO alerts (scan_id,mac,event_type,created_at_utc,details,email_status,desktop_status,telegram_status)
                    VALUES (?,?,'NEW_UNKNOWN_DEVICE',?,?,?,?,?)""",
                    (scan_id,mac,stamp,
                     "New MAC reported without an IP; admin review required"
                     if item["ip"] is None else
                     "Previously unseen MAC; requires admin review",
                     "PENDING" if email_enabled else "DISABLED",
                     "PENDING" if desktop_enabled else "DISABLED",
                     "PENDING" if telegram_enabled else "DISABLED"),
                )
            elif observed_at >= saved["last_seen_utc"]:
                gap = (datetime.fromisoformat(observed_at) - datetime.fromisoformat(saved["last_seen_utc"])).total_seconds()
                con.execute(
                    """UPDATE devices SET
                    last_ip=COALESCE(?,last_ip),
                    detected_name=COALESCE(?,detected_name),
                    detected_name_source=CASE WHEN ? IS NOT NULL
                        THEN ? ELSE detected_name_source END,
                    custom_name=COALESCE(?,custom_name),
                    manufacturer=COALESCE(?,manufacturer),
                    estimated_type=COALESCE(?,estimated_type),
                    owner=COALESCE(?,owner),
                    last_seen_utc=?,last_seen_scan_id=?,last_evidence=?,
                    last_arp_passes_seen=?, detection_episodes=detection_episodes+?
                    WHERE mac=?""",
                    (
                        item["ip"], detected_name, detected_name,source,custom_name,
                        item.get("manufacturer"),item.get("device_type"),item.get("owner"),
                        observed_at,scan_id,item["evidence"],item.get("arp_passes_seen",0),int(gap >= RECENT_EVIDENCE_SECONDS),mac,
                    ),
                )
            if saved is not None and saved["trust_status"] == "UNKNOWN" and not item.get("captured_at_utc"):
                previous = con.execute(
                    """SELECT created_at_utc FROM alerts WHERE mac=?
                       AND event_type IN ('NEW_UNKNOWN_DEVICE','UNKNOWN_DEVICE_REMINDER','MANUALLY_UNTRUSTED')
                       ORDER BY id DESC LIMIT 1""", (mac,),
                ).fetchone()
                if previous is not None:
                    age = (datetime.fromisoformat(stamp) - datetime.fromisoformat(previous[0])).total_seconds()
                    if age >= max(86400, reminder_seconds):
                        con.execute(
                            """INSERT INTO alerts(scan_id,mac,event_type,created_at_utc,details,email_status,desktop_status,telegram_status)
                               VALUES (?, ?, 'UNKNOWN_DEVICE_REMINDER', ?, ?, ?, ?, ?)""",
                            (scan_id, mac, stamp, "Device detected again after at least 24 hours without approval; review required",
                             "PENDING" if email_enabled else "DISABLED",
                     "PENDING" if desktop_enabled else "DISABLED",
                     "PENDING" if telegram_enabled else "DISABLED"),
                        )
            con.execute(
                """INSERT INTO observations (scan_id,mac,ip,evidence,observed_at_utc)
                VALUES (?,?,?,?,?)""",
                (scan_id,mac,item["ip"],item["evidence"],observed_at),
            )
    return scan_id, records


def inventory(
    con: sqlite3.Connection, *, trust_policy: str = "OFF_OR_FIXED",
    router_association_enabled: bool = True,
) -> list[dict[str, Any]]:
    latest = con.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    rows = con.execute(
        """SELECT d.*, o.ip AS latest_observed_ip
        FROM devices d LEFT JOIN observations o ON o.scan_id=d.last_seen_scan_id AND o.mac=d.mac
        ORDER BY d.trust_status ASC, d.last_seen_utc DESC, d.last_ip ASC"""
    ).fetchall()
    # Only a fresh direct AP association can establish Wi-Fi presence.
    # An ARP reply proves a recent response, never an association or departure.
    stations: dict[str, dict[str, Any]] = {}
    has_ap_data = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='wifi_stations'"
    ).fetchone() is not None
    if has_ap_data and router_association_enabled:
        stations = {
            station["mac"]: dict(station)
            for station in con.execute("SELECT * FROM wifi_stations")
        }
    hotspot_stations = {row['mac']: dict(row) for row in con.execute('SELECT * FROM hotspot_presence')}
    # Router joins are actual transition records; a startup baseline is not a join.
    ap_joins = {}
    if has_ap_data and router_association_enabled:
        ap_joins = {row[0]: row[1] for row in con.execute("SELECT mac, COUNT(*) FROM wifi_events WHERE event_type='CONNECTED' GROUP BY mac")}
    current = datetime.now(timezone.utc)

    def recent(timestamp: str | None, seconds: int = 40) -> bool:
        if not timestamp:
            return False
        try:
            instant = datetime.fromisoformat(timestamp)
            if instant.tzinfo is None:
                return False
            age = (current - instant).total_seconds()
            return 0 <= age < seconds
        except (TypeError, ValueError, OverflowError):
            return False

    output: list[dict[str, Any]] = []
    for row in rows:
        device = dict(row)
        device["name"] = device["custom_name"] or device["detected_name"] or "Unknown"
        device["mac_kind"] = mac_address_kind(device["mac"])
        device["legacy_trust"] = (
            device["trust_status"] == "TRUSTED" and not device["verified_at_utc"]
        )
        device["policy_reverify"] = (
            device["trust_status"] == "TRUSTED"
            and device["verification_mode"] == "FIXED"
            and trust_policy == "OFF_ONLY"
        )
        # Only verified approvals complying with the current network policy
        # count as Trusted. Preserve old SQL evidence for audit/re-review.
        if device["legacy_trust"] or device["policy_reverify"]:
            device["trust_status"] = "UNKNOWN"
        device["name_source"] = (
            "admin" if device["custom_name"] else
            (device["detected_name_source"] or "unavailable")
        )
        device["observation_state"] = (
            "OBSERVED_LATEST_SCAN" if device["last_seen_scan_id"] == latest
            else "NOT_OBSERVED_LATEST_SCAN"
        )
        # The latest single sweep is deliberately not a presence toggle.
        # Use a bounded window of actual recent evidence to avoid row flicker,
        # while never claiming a device is truly online based on ARP alone.
        device["recently_seen"] = recent(
            device["last_seen_utc"], seconds=RECENT_EVIDENCE_SECONDS,
        )
        device["ip_is_recent"] = bool(device["recently_seen"] and device["latest_observed_ip"] and device["latest_observed_ip"] == device["last_ip"])
        station = stations.get(device["mac"])
        hotspot = hotspot_stations.get(device['mac'])
        hotspot_status = evaluate_hotspot(hotspot, recent)
        device["confirmed_online"] = False
        if station and bool(station["associated"]) and recent(station["last_seen_utc"]):
            device["presence_status"] = "ROUTER_ASSOCIATED"
            device["presence_label"] = "Connected · AP verified"
            device["presence_detail"] = "Recent direct router association"
            device["confirmed_online"] = True
            device["recently_seen"] = True
        elif (station and not bool(station["associated"]) and
              recent(station["last_change_utc"]) and
              not (device["recently_seen"] and device["last_seen_utc"] > station["last_change_utc"])):
            device["presence_status"] = "ROUTER_DISCONNECTED"
            device["presence_label"] = "Disconnected · AP reported"
            device["presence_detail"] = "Recent router event or complete association snapshot"
            # An AP departure is not proof the device is absent from the LAN.
            device["recently_seen"] = device["recently_seen"] and device["last_seen_utc"] > station["last_change_utc"]
        elif hotspot_status == "CONNECTED":
            device["presence_status"] = "ROUTER_ASSOCIATED"
            device["presence_label"] = "Connected · Hotspot reported"
            device["presence_detail"] = "Recent complete Windows Hotspot client report"
            device["confirmed_online"] = True
            device["recently_seen"] = True
        elif hotspot_status == "PENDING":
            device["presence_status"] = "RECENT_ARP"
            device["presence_label"] = "Association awaiting confirmation"
            device["presence_detail"] = "One complete hotspot report omitted this device; waiting for confirmation"
        elif hotspot_status == "DISCONNECTED" and not (device["recently_seen"] and device["last_seen_utc"] > hotspot["last_report_utc"]):
            device["presence_status"] = "ROUTER_DISCONNECTED"
            device["presence_label"] = "Disconnected · Hotspot reported"
            device["presence_detail"] = "Absent from two consecutive complete hotspot client reports; LAN reachability is separate"
            device["recently_seen"] = device["recently_seen"] and device["last_seen_utc"] > hotspot["last_report_utc"]
        elif (not hotspot and device["observation_state"] == "OBSERVED_LATEST_SCAN" and
              "WINDOWS_HOTSPOT" in device["last_evidence"].split("+") and
              recent(device["last_seen_utc"], seconds=30)):
            device["presence_status"] = "ROUTER_ASSOCIATED"
            device["presence_label"] = "Connected · Hotspot reported"
            device["presence_detail"] = "Recent direct Windows Hotspot client report"
            device["confirmed_online"] = True
        elif device["recently_seen"] and device["last_evidence"] == "ROUTER_SNAPSHOT" and not station:
            device["presence_status"] = "RECENT_ARP"
            device["presence_label"] = "Recently reported"
            device["presence_detail"] = "Recent router report; current association is not verified"
        elif device["recently_seen"]:
            device["presence_status"] = "RECENT_ARP"
            device["presence_label"] = "Detected recently"
            device["presence_detail"] = (
                "A real scan recently detected this MAC; an active Wi-Fi "
                "connection has not been verified"
            )
        else:
            device["presence_status"] = "NOT_VERIFIED"
            device["presence_label"] = "Not detected recently"
            device["presence_detail"] = (
                "No recent response; this does not prove disconnection. "
                "Check saved history or a supported router association source."
            )
        device["observed_ap_joins"] = ap_joins.get(device["mac"], 0) if router_association_enabled else None
        device["observed_hotspot_rejoins"] = hotspot["rejoins"] if hotspot else None
        device["archived_unknown"] = (device["trust_status"] == "UNKNOWN" and not device["recently_seen"]
            and not recent(device["last_seen_utc"], UNKNOWN_ARCHIVE_SECONDS))
        output.append(device)
    return output


def approve_device(
    con: sqlite3.Connection, mac: str, *,
    name: str | None = None, owner: str | None = None,
    verification_mode: str | None = None,
    confirmed_mac: bool = False,
    confirmed_reconnected: bool = False,
    trust_policy: str = "OFF_ONLY",
    reviewed_by: str | None = None,
) -> None:
    mac = normalize_mac(mac)
    if verification_mode not in ("OFF", "FIXED"):
        raise ValueError("Confirm Private/Random MAC is Off or Fixed on the physical device.")
    if trust_policy == "OFF_ONLY" and verification_mode != "OFF":
        raise ValueError("This network requires Private/Random MAC set to Off before approval.")
    if trust_policy not in ("OFF_ONLY", "OFF_OR_FIXED"):
        raise ValueError("Unsupported network trust policy.")
    if not confirmed_mac or not confirmed_reconnected:
        raise ValueError("Verify the MAC on the device, reconnect it, and confirm both checks.")
    if reviewed_by is not None and len(reviewed_by) > 100:
        raise ValueError("Reviewer name is too long.")
    if name is not None and not (0 < len(name.strip()) <= 100):
        raise ValueError("Name must be 1–100 characters.")
    if owner is not None and not (0 < len(owner.strip()) <= 100):
        raise ValueError("Owner must be 1–100 characters.")
    with con:
        cur = con.execute(
            """UPDATE devices SET trust_status='TRUSTED',
            custom_name=COALESCE(?,custom_name),
            owner=COALESCE(?,owner),
            verified_at_utc=?,verification_mode=?,verified_by=?
            WHERE mac=?""",
            (name.strip() if name else None,owner.strip() if owner else None,
             utc_now(),verification_mode,reviewed_by,mac),
        )
    if cur.rowcount != 1:
        raise ValueError("Device not found. Run a scan first.")


def recent_alerts(con: sqlite3.Connection, limit: int = 20) -> list[dict[str, Any]]:
    return [dict(row) for row in con.execute(
        """SELECT a.*, s.network, o.ip AS observed_ip, o.evidence AS observed_evidence
           FROM alerts a JOIN scans s ON s.id=a.scan_id
           LEFT JOIN observations o ON o.scan_id=a.scan_id AND o.mac=a.mac
           ORDER BY a.id DESC LIMIT ?""", (limit,)
    )]



def recent_security_events(con: sqlite3.Connection, limit: int = 20):
    """Combine device and network events chronologically without ID collisions."""
    device_events = recent_alerts(con, limit)
    for event in device_events:
        event["network_event"] = False
    network_events = [dict(row) for row in con.execute(
        "SELECT * FROM network_events ORDER BY id DESC LIMIT ?", (limit,)
    )]
    for event in network_events:
        event["network_event"] = True
    return sorted(device_events + network_events,
                  key=lambda e: (datetime.fromisoformat(e["created_at_utc"]), e["id"]),
                  reverse=True)[:limit]
