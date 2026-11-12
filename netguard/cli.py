"""NetGuard terminal interface: scan, preserve, review, approve.

Run from project root with: python -m netguard.cli --help
"""
from __future__ import annotations

import argparse
from contextlib import closing
import sqlite3
import sys

from scanner.arp_scan import discover, enrich_devices, load_labels, validate_network
from .inventory import (
    approve_device, connect, ingest_scan, inventory, normalize_mac, recent_alerts
)
from .router_snapshot import load_router_snapshot
from .profiles import (
    active_profile, add_profile, edit_profile, inventory_db_for_router,
    list_profiles, open_profiles, select_profile,
)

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
    parser.add_argument("--db", default=None, help="Optional SQLite override; default is isolated per router profile")
    parser.add_argument("--profiles-db", default=None, help="Optional local router profile database")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan authorized LAN, persist inventory and detect new MACs")
    scan.add_argument("--network", required=False, help="Local CIDR; optional when a router profile is active")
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
    router_cmd = sub.add_parser("router", help="Configure customer router profiles (not a live router login)")
    router_sub = router_cmd.add_subparsers(dest="router_action", required=True)
    router_add = router_sub.add_parser("add", help="Create a router / network profile")
    router_add.add_argument("--name", required=True)
    router_add.add_argument("--vendor", required=True)
    router_add.add_argument("--model", default="")
    router_add.add_argument("--gateway", required=True)
    router_add.add_argument("--network", required=True)
    router_add.add_argument("--mode", choices=["arp", "snapshot"], default="arp")
    router_add.add_argument("--snapshot-path", default=None)
    router_add.add_argument("--interface", default=None, help="Optional Scapy network adapter name")
    router_sub.add_parser("list", help="List configured router profiles")
    router_sub.add_parser("show", help="Show active router and source type")
    router_use = router_sub.add_parser("use", help="Switch active router and inventory")
    router_use.add_argument("name")
    router_edit = router_sub.add_parser("edit", help="Update source, vendor, model or gateway")
    router_edit.add_argument("name")
    router_edit.add_argument("--vendor", default=None)
    router_edit.add_argument("--model", default=None)
    router_edit.add_argument("--gateway", default=None)
    router_edit.add_argument("--network", default=None,
                             help="Correct CIDR before the first scan only")
    router_edit.add_argument("--new-name", default=None)
    router_edit.add_argument("--mode", choices=["arp", "snapshot"], default=None)
    router_edit.add_argument("--snapshot-path", default=None)
    router_edit.add_argument("--interface", default=None, help="Optional Scapy network adapter name")
    args = parser.parse_args(argv)

    with closing(open_profiles(args.profiles_db or "results/router_profiles.sqlite3")) as profile_con:
        if args.command == "router":
            try:
                if args.router_action == "add":
                    router_id = add_profile(
                        profile_con, name=args.name, vendor=args.vendor,
                        model=args.model, gateway=args.gateway, network=args.network,
                        mode=args.mode, snapshot_path=args.snapshot_path,
                        interface=args.interface,
                    )
                    print(f"Router profile #{router_id} added. List with: router list")
                elif args.router_action == "use":
                    selected = select_profile(profile_con, args.name)
                    print(f"Active router: {selected['name']} (#{selected['id']})")
                elif args.router_action == "edit":
                    changed = edit_profile(
                        profile_con, args.name, vendor=args.vendor, model=args.model,
                        gateway=args.gateway, network=args.network,
                        new_name=args.new_name, mode=args.mode,
                        snapshot_path=args.snapshot_path,
                        interface=args.interface,
                    )
                    print(f"Updated profile: {changed['name']} (mode: {changed['mode']})")
                elif args.router_action == "show":
                    selected = active_profile(profile_con)
                    if selected:
                        print(f"Active: {selected['name']} | {selected['vendor']} {selected['model']} | "
                              f"Gateway: {selected['gateway']} | Network: {selected['network']} | "
                              f"Source: {selected['mode']} | Adapter: {selected['interface'] or 'auto'} | LIVE ROUTER API: NOT CONFIGURED")
                    else:
                        print("No router profile configured.")
                elif args.router_action == "list":
                    routers = list_profiles(profile_con)
                    for r in routers:
                        print(f"{'*' if r['active'] else ' '} {r['name']} | "
                              f"{r['vendor']} {r['model']} | {r['gateway']} | "
                              f"{r['network']} | mode={r['mode']}")
                    if not routers:
                        print("No router profiles yet.")
            except (ValueError, sqlite3.IntegrityError) as exc:
                parser.error(str(exc))
            return 0
        selected_router = active_profile(profile_con)

    inventory_db = inventory_db_for_router(selected_router, args.db)
    if args.command == "scan":
        if not args.authorized:
            parser.error("Only scan networks you own or are authorized to test. Add --authorized.")
        if not 1 <= args.passes <= 5:
            parser.error("--passes must be 1–5")
        if not 1 <= args.timeout <= 10:
            parser.error("--timeout must be 1–10")
        try:
            if selected_router:
                if args.network is not None and str(validate_network(args.network)) != selected_router["network"]:
                    raise ValueError("Network differs from active router profile. Use 'router use' or add another profile.")
                network = validate_network(selected_router["network"])
            elif args.network is not None:
                network = validate_network(args.network)
            else:
                raise ValueError("Set --network or configure an active profile using 'router add'.")
            labels = load_labels(args.labels)
            source_path = args.router_json
            if not source_path and selected_router and selected_router["mode"] == "snapshot":
                source_path = selected_router["snapshot_path"]
            router = load_router_snapshot(source_path, str(network)) if source_path else []
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(str(exc))
        label = selected_router["name"] if selected_router else "ad hoc network"
        print(f"NetGuard | Router: {label} | Authorized LAN: {network} | {args.passes} ARP sweeps")
        try:
            arp_devices = enrich_devices(
                discover(network, args.interface or (selected_router["interface"] if selected_router else None), args.timeout, args.passes), labels
            )
        except Exception as exc:
            print(f"ERROR: Cannot scan: {exc}", file=sys.stderr)
            return 2

        with closing(connect(inventory_db)) as con:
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

    with closing(connect(inventory_db)) as con:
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
