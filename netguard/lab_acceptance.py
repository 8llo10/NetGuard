"""Operator-attested acceptance evidence, isolated per authorized network.

Nothing in this module runs a packet scan or automatically asserts that a
physical phone, router, Wi-Fi association or disconnection has been tested.
A recorded PASS is the signed-in administrator's statement, not CI proof.
"""
from __future__ import annotations

import csv
import io
import sqlite3
from datetime import datetime, timezone

LAB_CHECKS = (
    ("LAB-01", "Physical router and adapter", "Check the real router model, host adapter, gateway, mask and CIDR.", False),
    ("LAB-02", "Two real test clients", "Connect two consenting physical phones on the same permitted LAN.", False),
    ("LAB-03", "IP and MAC matched", "Match a phone's per-network Wi-Fi IP and MAC to its actual ARP observation.", True),
    ("LAB-04", "Unknown device alert", "Observe a previously unseen MAC and its first-seen UNKNOWN alert.", True),
    ("LAB-05", "Stable MAC and trust review", "Inspect device MAC privacy settings, reconnect, verify the new MAC and approve.", True),
    ("LAB-06", "Persistence after restart", "Restart the local app and verify trusted records and scan history persist.", True),
    ("LAB-07", "Disconnect does not imply offline", "Disconnect a test phone; confirm missed ARP responses are NOT labelled proven offline.", True),
    ("LAB-08", "Submission screenshots", "Capture genuine dashboard, device, alert, history and settings evidence and redact identifiers.", False),
    ("LAB-09", "Native Windows notification", "Close the browser, join an authorized test client and verify the actual Windows notification identifies the event.", True),
    ("LAB-10", "Notification cooldown", "Leave the test device unapproved and verify repeated observations do not generate duplicate events before the configured reminder interval.", True),
    ("LAB-11", "Windows Hotspot presence", "Compare the client list and NetGuard through connection, missed reports and reconnection; do not claim absence if the source fails.", True),
    ("LAB-12", "Monitoring interruption and recovery", "Disconnect the selected adapter, verify the failure diagnostic, reconnect and verify recovery.", True),
    ("LAB-13", "Continuous operation", "Observe at least 30 minutes of monitoring with the browser closed; check history, notifications and disk use.", True),
    ("LAB-14", "Access and session protection", "Verify signed-out requests are blocked, sign out, and confirm a previous session no longer grants access.", False),
    ("LAB-15", "Fresh installation", "Run the isolated verification script and verify setup and sign-in from a clean client workspace.", False),
)
CHECK_IDS = frozenset(row[0] for row in LAB_CHECKS)
STATUSES = frozenset(("NOT_RUN", "PASS", "FAIL", "BLOCKED"))


def _ensure_table(con: sqlite3.Connection) -> None:
    con.execute("""
        CREATE TABLE IF NOT EXISTS lab_checks(
            check_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK(status IN ('NOT_RUN','PASS','FAIL','BLOCKED')),
            scan_id INTEGER REFERENCES scans(id),
            note TEXT NOT NULL DEFAULT '',
            verified_by TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        )
    """)
    con.commit()


def record_check(con: sqlite3.Connection, *, check_id: str, status: str,
                 note: str, scan_id: str | int | None, reviewer: str) -> None:
    """Persist explicit reviewer evidence only; reject made-up scan IDs."""
    if check_id not in CHECK_IDS:
        raise ValueError("Unknown acceptance test.")
    if status not in STATUSES:
        raise ValueError("Select a valid test result.")
    if not reviewer or len(reviewer) > 100:
        raise ValueError("A signed-in reviewer is required.")
    if len(note) > 320:
        raise ValueError("Evidence notes must be at most 320 characters.")
    note = note.strip()
    if status == "PASS" and len(note) < 8:
        raise ValueError("To record a pass, describe the real evidence (at least 8 characters).")
    row_def = next(x for x in LAB_CHECKS if x[0] == check_id)
    parsed_scan_id = None
    if scan_id not in (None, ""):
        try:
            parsed_scan_id = int(scan_id)
        except (ValueError, TypeError) as exc:
            raise ValueError("Choose a saved scan from this network.") from exc
        if parsed_scan_id <= 0:
            raise ValueError("Invalid saved scan ID.")
    if status == "PASS" and row_def[3] and parsed_scan_id is None:
        raise ValueError("A pass for this test must link to a real saved scan.")
    _ensure_table(con)
    if parsed_scan_id is not None:
        exists = con.execute("SELECT 1 FROM scans WHERE id=?", (parsed_scan_id,)).fetchone()
        if exists is None:
            raise ValueError("This scan does not exist in the selected network.")
    with con:
        con.execute("""
            INSERT INTO lab_checks(check_id,status,scan_id,note,verified_by,updated_at_utc)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(check_id) DO UPDATE SET
              status=excluded.status, scan_id=excluded.scan_id,
              note=excluded.note,verified_by=excluded.verified_by,
              updated_at_utc=excluded.updated_at_utc
        """, (check_id, status, parsed_scan_id, note, reviewer,
              datetime.now(timezone.utc).isoformat(timespec="seconds")))


def acceptance_report(con: sqlite3.Connection) -> dict:
    """Local SQLite facts and human assertions shown as distinct evidence types."""
    _ensure_table(con)
    current = {row["check_id"]: dict(row) for row in con.execute("SELECT * FROM lab_checks")}
    checks = []
    for key, title, instruction, requires_scan in LAB_CHECKS:
        saved = current.get(key, {})
        checks.append({
            "key": key, "title": title, "instruction": instruction,
            "requires_scan": requires_scan,
            "status": saved.get("status", "NOT_RUN"),
            "note": saved.get("note", ""),
            "scan_id": saved.get("scan_id"),
            "reviewer": saved.get("verified_by", ""),
            "updated_at_utc": saved.get("updated_at_utc"),
        })
    scans = [dict(x) for x in con.execute(
        "SELECT id,scanned_at_utc,arp_count,observed_count FROM scans ORDER BY id DESC LIMIT 40"
    )]
    counts = dict(con.execute("""
        SELECT
          (SELECT COUNT(*) FROM scans) AS scans,
          (SELECT COUNT(*) FROM devices) AS observed_identifiers,
          (SELECT COUNT(*) FROM alerts WHERE event_type='NEW_UNKNOWN_DEVICE') AS new_mac_alerts,
          (SELECT COUNT(*) FROM devices WHERE verified_at_utc IS NOT NULL) AS review_records
    """).fetchone())
    return {
        "checks": checks, "scans": scans, "counts": counts,
        "operator_passed": sum(x["status"] == "PASS" for x in checks),
        "all_operator_passed": all(x["status"] == "PASS" for x in checks),
    }


def acceptance_csv(report: dict) -> str:
    """Safe exported status sheet: no device identifiers or free-form notes."""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["test_id", "test_name", "operator_status",
                     "linked_scan_id", "recorded_at_utc"])
    for row in report["checks"]:
        writer.writerow([row["key"], row["title"], row["status"],
                         row["scan_id"] or "", row["updated_at_utc"] or ""])
    return output.getvalue()
