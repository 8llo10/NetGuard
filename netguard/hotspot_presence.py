"""Persistent Windows hotspot association evidence, separate from ARP."""

def ensure(con):
    con.execute("""CREATE TABLE IF NOT EXISTS hotspot_presence (
        mac TEXT PRIMARY KEY, associated INTEGER NOT NULL, missed INTEGER NOT NULL DEFAULT 0,
        last_report_utc TEXT NOT NULL, last_positive_utc TEXT NOT NULL
    )""")
    if 'rejoins' not in {row[1] for row in con.execute('PRAGMA table_info(hotspot_presence)')}:
        con.execute('ALTER TABLE hotspot_presence ADD COLUMN rejoins INTEGER NOT NULL DEFAULT 0')

def reconcile(con, clients, stamp):
    """Only a successful complete enumeration can advance missed reports."""
    current = {item["mac"] for item in clients if item["evidence"] == "WINDOWS_HOTSPOT"}
    for mac in current:
        con.execute("""INSERT INTO hotspot_presence(mac,associated,missed,last_report_utc,last_positive_utc)
            VALUES (?,1,0,?,?) ON CONFLICT(mac) DO UPDATE SET
            rejoins=hotspot_presence.rejoins+CASE WHEN hotspot_presence.associated=0 THEN 1 ELSE 0 END,
            associated=1, missed=0, last_report_utc=excluded.last_report_utc,
            last_positive_utc=excluded.last_positive_utc""", (mac,stamp,stamp))
    for row in con.execute("SELECT mac FROM hotspot_presence").fetchall():
        if row[0] not in current:
            con.execute("""UPDATE hotspot_presence SET missed=MIN(2,missed+1),
                associated=CASE WHEN missed+1>=2 THEN 0 ELSE associated END,
                last_report_utc=? WHERE mac=?""", (stamp,row[0]))

def evaluate(station, recent):
    if not station or not recent(station["last_report_utc"], 90):
        return None
    if station["associated"]:
        if station["missed"]:
            return "PENDING"
        if recent(station["last_positive_utc"],90):
            return "CONNECTED"
    elif station["missed"] >= 2:
        return "DISCONNECTED"
    return None
