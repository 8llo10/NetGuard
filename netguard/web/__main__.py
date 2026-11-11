"""NetGuard web runner; no default passwords and no Internet-facing dev server."""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import create_app
from .auth import create_admin


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="NetGuard local web app")
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("create-admin", help="Add or securely reset a local admin login")
    setup.add_argument("--username", default="admin")
    run = commands.add_parser("run", help="Run the local Flask web app")
    run.add_argument("--host", default="127.0.0.1", help="Bind address (default localhost only)")
    run.add_argument("--port", type=int, default=5000)
    run.add_argument("--interval", type=int, default=90, help="Auto scan period in seconds (>=30)")
    run.add_argument("--no-monitor", action="store_true")
    args = parser.parse_args(argv)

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

    if args.port < 1 or args.port > 65535 or args.interval < 30:
        parser.error("--port must be 1–65535 and --interval at least 30 seconds")
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "WARNING: Flask's built-in development server is NOT production safe. "
            "Use a hardened HTTPS reverse proxy and production WSGI server "
            "for any other host/network deployment.",
            file=sys.stderr,
        )
        if args.host == "0.0.0.0":
            print("WARNING: This exposes the dev server on reachable interfaces.", file=sys.stderr)
    app = create_app()
    if not args.no_monitor:
        app.extensions["netguard_scan"].start_monitor(args.interval)
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
