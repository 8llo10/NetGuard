"""NetGuard web runner; no default passwords and no Internet-facing dev server."""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import create_app
from .auth import create_admin
from netguard.workspace_lock import workspace_lock


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="NetGuard local web app")
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("create-admin", help="Add or securely reset a local admin login")
    setup.add_argument("--username", default="admin")
    run = commands.add_parser("run", help="Run the local Flask web app")
    run.add_argument(
        "--host", default="127.0.0.1",
        choices=("127.0.0.1", "localhost", "::1"),
        help="Local loopback address only (public interfaces are intentionally forbidden)",
    )
    run.add_argument("--port", type=int, default=5000)
    run.add_argument("--interval", type=int, default=10, help="Auto scan period in seconds (>=10); page updates each second")
    run.add_argument("--no-monitor", action="store_true")
    restore_parser = commands.add_parser("restore-network", help="Restore a selected network backup while NetGuard is stopped")
    restore_parser.add_argument("--backup", required=True)
    restore_parser.add_argument("--confirm", required=True, choices=["RESTORE"])
    args = parser.parse_args(argv)

    if args.command == "restore-network":
        from .services import active_router, device_database
        from netguard.local_maintenance import restore
        from .auth import verify_user, audit_action
        app = create_app()
        with app.app_context():
            username = input("Administrator username: ")
            if not verify_user(username, getpass.getpass("Administrator password: ")):
                print("Authentication failed.", file=sys.stderr)
                return 1
            router = active_router(app)
            if not router:
                print("Select the network before stopping NetGuard.", file=sys.stderr)
                return 1
            try:
                with workspace_lock(app.config['DATA_DIR']):
                    safety = restore(device_database(app, router), args.backup)
                    audit_action(username, 'INVENTORY_RESTORED', network_id=router['id'])
            except Exception as exc:
                print(f"Restore failed: {exc}", file=sys.stderr)
                return 1
            print(f"Restored. Previous data saved in {safety.name}")
        return 0

    if args.command == "create-admin":
        app = create_app()
        first = getpass.getpass("Choose a password (at least 12 characters): ")
        confirmation = getpass.getpass("Confirm password: ")
        if first != confirmation:
            print("ERROR: Passwords do not match.", file=sys.stderr)
            return 1
        try:
            create_admin(Path(app.config["AUTH_DB"]), args.username, first)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(f"Admin account '{args.username}' created/updated securely.")
        return 0

    if args.port < 1 or args.port > 65535 or args.interval < 10:
        parser.error("--port must be 1–65535 and --interval at least 10 seconds")
    app = create_app()
    try:
        with workspace_lock(app.config["DATA_DIR"]):
            if not args.no_monitor:
                app.extensions["netguard_scan"].start_monitor(args.interval)
            try:
                app.run(host=args.host, port=args.port, debug=False, use_reloader=False, threaded=True)
            finally:
                app.extensions["netguard_scan"].stop_monitor()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
