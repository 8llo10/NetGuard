"""NetGuard terminal interface: scan, preserve, review, approve.

Run from project root with: python -m netguard.cli --help
"""
from __future__ import annotations

import argparse
import sys

from scanner.arp_scan import discover, enrich_devices, load_labels, validate_network
from .inventory import (
    approve_device, connect, ingest_scan, inventory, normalize_mac, recent_alerts
)
from .router_snapshot import load_router_snapshot

DEFAULT_DB = "results/netguard.sqlite3"


def print_inventory(con) -> None:
    devices = inventory(con)
    print(f"\nINVENTORY: {len(devices)} unique MAC addresses ever discovered")
    print("OBSERVED_LATEST_SCAN is evidence in the latest attempt, NOT proof of full connectivity.")
    for dev in devices:
        name = dev["name"]
        label = dev["trust_status"]
        source = dev["name_source"]
        print(
            f"{label:<7} | {dev['last_ip']:<15} | {dev['mac']} | "
            f"Name: {name} [{source}]"
        )
        print(
            f"  Observation: {dev['observation_state']} | "
            f"Evidence: {dev['last_evidence']} | "
            f"Last seen UTC: {dev['last_seen_utc']}"
        )
    if not devices:
        print("No saved devices yet.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="NetGuard evidence-based device inventory")
    parser.add_argument("--db", default=DEFAULT_DB, help="Local SQLite database (gitignored)")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan authorized LAN, persist inventory and detect new MACs")
    scan.add_argument("--network", required=True, help="Explicit local CIDR (e.g. 192.168.68.0/24)")
    scan.add_argument("--authorized", action="store_true", help="Confirm permission to scan")
    scan.add_argument("--passes", type=int, default=3, help="ARP sweeps 1–5")
    scan.add_argument("--timeout", type=float, default=3.0, help="Seconds per ARP sweep (1–10)")
    scan.add_argument("--interface", default=None)
    scan.add_argument("--labels", default=None, help="Private manual labels JSON")
    scan.add_argument(
        "--router-json", default=None,
        help="Optional recently captured router *online clients* JSON; NOT an automatic connection"
    )
    sub.add_parser("devices", help="Show all previously discovered devices with last-seen evidence")
    sub.add_parser("alerts", help="List newly discovered unapproved MAC alerts")
    approve = sub.add_parser("approve", help="Approve a checked MAC and optionally set friendly name/owner")
    approve.add_argument("mac")
    approve.add_argument("--name", default=None)
    approve.add_argument("--owner", default=None)
    args = parser.parse_args(argv)

    if args.command == "scan":
        if not args.authorized:
            parser.error("Only scan networks you own or are authorized to test. Add --authorized.")
        if not 1 <= args.passes <= 5:
            parser.error("--passes must be 1–5")
        if not 1 <= args.timeout <= 10:
            parser.error("--timeout must be 1–10")
        try:
            network = validate_network(args.network)
            labels = load_labels(args.labels)
            router = load_router_snapshot(args.router_json, str(network)) if args.router_json else []
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(str(exc))
        print(f"NetGuard | Authorized LAN: {network} | {args.passes} ARP sweeps")
        try:
            arp_devices = enrich_devices(
                discover(network, args.interface, args.timeout, args.passes), labels
            )
        except Exception as exc:
            print(f"ERROR: Cannot scan: {exc}", file=sys.stderr)
            return 2

        with connect(args.db) as con:
            scan_id, observed = ingest_scan(
                con, str(network), arp_devices, router, passes=args.passes
            )
            alerts = con.execute(
                "SELECT COUNT(*) FROM alerts WHERE scan_id=?", (scan_id,)
            ).fetchone()[0]
            print(
                f"Scan #{scan_id}: {len(arp_devices)} ARP devices, "
                f"{len(router)} router snapshot clients, "
                f"{len(observed)} unique observed devices; "
                f"{alerts} new unknown alert(s)."
            )
            print_inventory(con)
        return 0

    with connect(args.db) as con:
        if args.command == "devices":
            print_inventory(con)
        elif args.command == "approve":
            try:
                approve_device(con, args.mac, name=args.name, owner=args.owner)
            except ValueError as exc:
                parser.error(str(exc))
            print(f"Approved {normalize_mac(args.mac)} as TRUSTED.")
        elif args.command == "alerts":
            items = recent_alerts(con)
            for a in items:
                print(
                    f"{a['created_at_utc']} | {a['event_type']} | {a['mac']}"
                )
            if not items:
                print("No new-device alerts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
