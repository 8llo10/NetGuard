"""NetGuard Cloud Agent — customer LAN probe with authenticated HTTPS upload.

Start on an authorized Windows computer *inside* the customer's network.
A public Vercel process cannot send ARP frames to a private local network.
No router admin password is collected, no listening public ports.
"""
from __future__ import annotations

import getpass
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request

from agent import local_networks, discover

CLOUD = "https://netguard-client-preview.vercel.app"
INTERVAL_SECONDS = 90


def post(endpoint: str, payload: dict, token: str) -> dict:
    serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        CLOUD + endpoint, data=serialized, method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "NetGuard-LocalAgent/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            return json.loads(res.read(102400).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        response = exc.read(300).decode("utf-8", errors="replace")
        raise RuntimeError(f"NetGuard server HTTP {exc.code}: {response}") from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RuntimeError(f"Secure cloud connection failed: {exc}") from None


def poll_commands(token: str) -> dict:
    req = urllib.request.Request(
        CLOUD + "/api/agent/commands",
        headers={"Authorization": f"Bearer {token}",
                 "User-Agent": "NetGuard-LocalAgent/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=20) as res:
        return json.loads(res.read(4096).decode("utf-8"))


def configured_network(token: str):
    request = urllib.request.Request(
        CLOUD + "/api/agent/config",
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "NetGuard-LocalAgent/1.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        data = json.loads(response.read(4096).decode("utf-8"))
    return data.get("network")


def choose_interface(expected_network=None):
    choices = local_networks()
    if not choices:
        raise RuntimeError(
            "No permitted active private IPv4 networks found. "
            "Connect this Windows computer to the test Wi-Fi/Ethernet first."
        )
    if expected_network:
        valid = [row for row in choices if row["cidr"] == expected_network]
        if len(valid) == 1:
            print("Using authorized network configured in NetGuard:", expected_network)
            return valid[0]
        if not valid:
            raise RuntimeError(
                "The configured network is not active on this PC: "
                + expected_network
                + ". Check the router CIDR in NetGuard Settings and connect this PC to that LAN."
            )
        choices = valid
    print("\nReal local private IPv4 interfaces (maximum scan scope /24):")
    for n, row in enumerate(choices, start=1):
        print(f" {n}. {row['name']}: {row['ip']}  subnet={row['cidr']}")
    while True:
        answer = input("Choose the number of your AUTHORIZED LAN: ").strip()
        try:
            number = int(answer)
        except ValueError:
            continue
        if 1 <= number <= len(choices):
            return choices[number - 1]


def run():
    print("=" * 63)
    print(" NetGuard Cloud Agent — REAL authorized local ARP discovery")
    print("=" * 63)
    print("Cloud dashboard: " + CLOUD)
    print("The agent reads ARP replies on your local authorized network.")
    print("It uploads detected device IP/MAC and scan time over HTTPS to")
    print("your private NetGuard workspace in PostgreSQL.")
    print("It DOES NOT read or change router credentials.")
    print("It DOES NOT guarantee detection of all connected devices.")
    print("")
    print("To obtain your key: cloud dashboard > Network Settings >")
    print("Generate Agent Key. Never disclose the key publicly.")
    token = os.environ.get("NETGUARD_AGENT_KEY", "").strip()
    if not token:
        token = getpass.getpass("Paste your private NetGuard Agent Key: ").strip()
    if not token.startswith("ng_") or len(token) < 35 or len(token) > 100:
        raise RuntimeError("Invalid agent-key format. Generate a new key in NetGuard Settings.")

    profile = configured_network(token)
    selected = choose_interface(profile["network"] if profile else None)
    print(f"\nSelected: {selected['name']} / {selected['cidr']}")
    consent = input(
        "I own or am authorized to scan this LAN and upload IP/MAC to NetGuard cloud [yes/no]: "
    ).strip().lower()
    if consent != "yes":
        print("Authorization not granted. No scan was performed.")
        return 1

    # Verify the customer key before sending any device data.
    post("/api/agent/heartbeat", {"status": "connected"}, token)
    print("\nAgent authenticated. Scan starts now, then approximately every 90 seconds.")
    print("Leave this window running. Press Ctrl+C to stop.")
    next_periodic = 0.0
    next_poll = 0.0
    pending_seq = None
    try:
        while True:
            now_monotonic = time.monotonic()
            if now_monotonic >= next_poll:
                try:
                    commands = poll_commands(token)
                    pending_seq = commands.get("request_seq") if commands.get("scan_requested") else None
                except Exception as exc:
                    print(f"Cloud command poll: {exc}", file=sys.stderr)
                next_poll = time.monotonic() + 5

            if time.monotonic() < next_periodic and pending_seq is None:
                time.sleep(2)
                continue

            # A manual button request triggers a scan within ~5s of polling;
            # routine monitoring still runs at the configured interval.
            triggered_seq = pending_seq
            pending_seq = None
            next_periodic = time.monotonic() + INTERVAL_SECONDS
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            try:
                observed = discover(selected["cidr"], selected["ip"], passes=3)
                # Never invent names from MAC vendor information.
                records = [
                    {
                        "ip": dev["ip"],
                        "mac": dev["mac"],
                        "name": (
                            socket.gethostname()
                            if dev["ip"] == selected["ip"]
                            else None
                        ),
                    }
                    for dev in observed
                ]
                payload = {"network": selected["cidr"], "devices": records}
                if triggered_seq is not None:
                    payload["request_seq"] = int(triggered_seq)
                result = post("/api/agent/observations", payload, token)
                print(
                    f"[{now}] Scan #{result['scan_id']}: "
                    f"{result['observed']} responding MAC(s), "
                    f"{result['new_alerts']} new unknown alert(s)."
                )
            except Exception as exc:
                print(f"[{now}] Scan/upload ERROR: {exc}", file=sys.stderr)
                try:
                    post(
                        "/api/agent/heartbeat",
                        {"status": "error", "error": str(exc)[:300]},
                        token,
                    )
                    if triggered_seq is not None:
                        post("/api/agent/ack", {"request_seq": int(triggered_seq)}, token)
                except Exception:
                    pass
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nNetGuard Agent stopped by operator.")
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except Exception as exc:
        print("ERROR:", exc, file=sys.stderr)
        raise SystemExit(1)
