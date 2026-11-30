"""Evidence-based security events and persistent monitoring health.

A network event is not a device identity. No synthetic MAC or scan is created.
All writes participate in the caller's transaction.
"""
from __future__ import annotations

from datetime import datetime, timezone

EVENT_LABELS = {
    "NEW_UNKNOWN_DEVICE": "New unknown device",
    "UNKNOWN_DEVICE_REMINDER": "Unknown device reminder",
    "MANUALLY_UNTRUSTED": "Trust revoked",
    "IP_CONFLICT": "Possible IP conflict",
    "DEVICE_IP_CHANGED": "Device IP changed",
    "IP_OWNER_CHANGED": "IP associated with a different MAC",
    "GATEWAY_MAC_CHANGED": "Gateway MAC changed",
    "MONITORING_FAILURE": "Monitoring failed",
    "MONITORING_RESTORED": "Monitoring restored",
    "NETWORK_UNREACHABLE": "Network adapter unavailable",
}

def initialize(con):
    con.executescript("""
        CREATE TABLE IF NOT EXISTS network_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL, event_key TEXT NOT NULL,
            created_at_utc TEXT NOT NULL, network TEXT NOT NULL,
            details TEXT NOT NULL, mac TEXT, observed_ip TEXT,
            observed_evidence TEXT, scan_id INTEGER REFERENCES scans(id),
            email_status TEXT NOT NULL DEFAULT 'DISABLED',
            email_attempts INTEGER NOT NULL DEFAULT 0,
            email_next_utc TEXT, email_sent_utc TEXT,
            desktop_status TEXT NOT NULL DEFAULT 'DISABLED',
            desktop_attempts INTEGER NOT NULL DEFAULT 0,
            desktop_next_utc TEXT, desktop_sent_utc TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_network_event_key ON network_events(event_key, created_at_utc);
        CREATE TABLE IF NOT EXISTS security_state (
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
    """)

def state(con, key, default=""):
    row = con.execute("SELECT value FROM security_state WHERE key=?", (key,)).fetchone()
    return row[0] if row else default

def set_state(con, key, value):
    con.execute("INSERT INTO security_state(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key,str(value)))

def record(con, kind, key, network, stamp, details, *, mac=None, ip=None,
           evidence=None, scan_id=None, desktop=False, email=False, telegram=False, cooldown=1800):
    previous = con.execute("SELECT created_at_utc FROM network_events WHERE event_key=? ORDER BY id DESC LIMIT 1", (key,)).fetchone()
    if previous and cooldown:
        age = (datetime.fromisoformat(stamp) - datetime.fromisoformat(previous[0])).total_seconds()
        if age < cooldown:
            return False
    con.execute("""INSERT INTO network_events
        (event_type,event_key,created_at_utc,network,details,mac,observed_ip,
         observed_evidence,scan_id,email_status,desktop_status,telegram_status)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (kind,key,stamp,network,details,mac,ip,evidence,scan_id,
         "PENDING" if email else "DISABLED", "PENDING" if desktop else "DISABLED", "PENDING" if telegram else "DISABLED"))
    return True

def inspect_scan(con, network, stamp, scan_id, records, *, desktop=False, email=False, telegram=False, cooldown=1800, gateway=None, arp_pairs=None):
    # Only current ARP replies or live hotspot/neighbor evidence can support
    # a possible IP conflict. Imported snapshots are not live evidence.
    live = [r for r in records if r.get("ip") and
            set(r["evidence"].split("+")) & {"ARP","WINDOWS_HOTSPOT","WINDOWS_NEIGHBOR"}]
    by_ip = {}
    for r in live:
        by_ip.setdefault(r["ip"],set()).add(r["mac"])
    # Preserve all independently observed ARP pairs before MAC-level merging.
    for r in arp_pairs or []:
        if r.get("ip"):
            by_ip.setdefault(r["ip"],set()).add(r["mac"].lower())
    options = dict(scan_id=scan_id, desktop=desktop, email=email, telegram=telegram, cooldown=cooldown)
    for ip, macs in by_ip.items():
        if len(macs) > 1:
            record(con,"IP_CONFLICT","conflict:"+ip,network,stamp,
                   f"Multiple MAC addresses reported IP {ip} in one scan: "+", ".join(sorted(macs)),
                   ip=ip,evidence="Current discovery cycle",**options)
            continue
        mac = next(iter(macs))
        previous = state(con,"ip-owner:"+ip)
        if previous and previous != mac and any(r["ip"] == ip and r["mac"] == mac for r in live):
            record(con,"IP_OWNER_CHANGED","owner:"+ip,network,stamp,
                   f"Previous MAC {previous}; current MAC {mac}. DHCP reassignment is possible.",
                   mac=mac,ip=ip,evidence="Current discovery cycle",**options)
        set_state(con,"ip-owner:"+ip,mac)
    for r in live:
        mac,ip = r["mac"],r["ip"]
        if len(by_ip[ip]) != 1:
            continue
        old = con.execute("SELECT last_ip FROM devices WHERE mac=?", (mac,)).fetchone()
        if old and old[0] and old[0] != ip:
            record(con,"DEVICE_IP_CHANGED","ip-change:"+mac,network,stamp,
                   f"IP changed from {old[0]} to {ip}. This may be normal DHCP activity.",
                   mac=mac,ip=ip,evidence=r["evidence"],**options)
    if gateway:
        ip,mac = gateway
        if state(con,"gateway-ip") != ip:
            set_state(con,"gateway-ip",ip)
            set_state(con,"gateway-mac","")
            set_state(con,"gateway-candidate","")
        previous = state(con,"gateway-mac")
        candidate = state(con,"gateway-candidate")
        if not previous:
            set_state(con,"gateway-mac",mac)
        elif previous != mac:
            if candidate == mac:
                record(con,"GATEWAY_MAC_CHANGED","gateway:"+ip,network,stamp,
                       f"Gateway MAC changed from {previous} to {mac}; confirmed across two observations. Verify router identity.",
                       mac=mac,ip=ip,evidence="Gateway ARP reply",**options)
                set_state(con,"gateway-mac",mac)
                set_state(con,"gateway-candidate","")
            else:
                set_state(con,"gateway-candidate",mac)
        else:
            set_state(con,"gateway-candidate","")
    else:
        set_state(con,"gateway-candidate","")

def monitor_health(con, network, *, success, adapter_error=False, desktop=False, email=False, telegram=False, stamp=None):
    stamp = stamp or datetime.now(timezone.utc).isoformat()
    failures = int(state(con,"monitor-failures","0"))
    incident = state(con,"monitor-incident")
    if success:
        if incident:
            record(con,"MONITORING_RESTORED","monitor-restored",network,stamp,
                   "A successful discovery cycle followed a monitoring outage.",
                   desktop=desktop,email=email,telegram=telegram,cooldown=0)
        set_state(con,"monitor-failures",0)
        set_state(con,"monitor-incident","")
    else:
        failures += 1
        set_state(con,"monitor-failures",failures)
        if failures >= 3 and not incident:
            kind = "NETWORK_UNREACHABLE" if adapter_error else "MONITORING_FAILURE"
            record(con,kind,"monitor-failed",network,stamp,
                   "Three consecutive discovery attempts failed. Check adapter, capture permissions and network settings.",
                   desktop=desktop,email=email,telegram=telegram,cooldown=0)
            set_state(con,"monitor-incident",kind)
