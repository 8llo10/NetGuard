"""NetGuard phase 1: authorized, local-network ARP discovery.

Run from an elevated PowerShell terminal on Windows with Npcap installed.
This script does not authorize/reject devices, identify attackers, or block traffic.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone
from typing import Any

ALLOWED_PRIVATE_RANGES = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def validate_network(text: str) -> ipaddress.IPv4Network:
    """Accept one explicit RFC1918 IPv4 subnet with <=256 addresses."""
    try:
        network = ipaddress.IPv4Network(text, strict=True)
    except ValueError as exc:
        raise ValueError(
            "Enter the network in CIDR format, e.g. 192.168.1.0/24, not a device IP."
        ) from exc
    if network.num_addresses > 256:
        raise ValueError("For this initial test, the subnet must have at most 256 addresses (such as /24).")
    if not any(network.subnet_of(block) for block in ALLOWED_PRIVATE_RANGES):
        raise ValueError("Only RFC1918 private local networks are allowed.")
    return network


def interpret_answers(answered: Any) -> list[dict[str, str | None]]:
    """Convert received ARP responses to unique, predictable device records."""
    from scapy.all import ARP

    devices: dict[tuple[str, str], dict[str, str | None]] = {}
    for _sent, response in answered:
        layer = response[ARP]
        ip = str(layer.psrc).strip()
        mac = str(layer.hwsrc).strip().lower()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if not mac or mac == "00:00:00:00:00:00":
            continue
        devices[(ip, mac)] = {"ip": ip, "mac": mac, "hostname": None}
    return sorted(devices.values(), key=lambda device: ipaddress.IPv4Address(str(device["ip"])))


def discover(network: ipaddress.IPv4Network, interface: str | None, timeout: float) -> list[dict[str, str | None]]:
    from scapy.all import ARP, Ether, srp

    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
    kwargs: dict[str, Any] = {"timeout": timeout, "retry": 0, "verbose": False}
    if interface:
        kwargs["iface"] = interface
    answered, _unanswered = srp(request, **kwargs)
    return interpret_answers(answered)


def main() -> int:
    parser = argparse.ArgumentParser(description="NetGuard: authorized LAN device discovery using Scapy ARP")
    parser.add_argument("--network", required=True, help="Your authorized LAN CIDR, e.g. 192.168.1.0/24")
    parser.add_argument("--authorized", action="store_true", help="Confirm you have permission to scan this network")
    parser.add_argument("--interface", default=None, help="Optional network interface name if your computer has multiple adapters")
    parser.add_argument("--timeout", type=float, default=3.0, help="Response timeout in seconds (1–10)")
    parser.add_argument("--json", action="store_true", help="Print results as JSON (do not publish real IP/MAC values)")
    args = parser.parse_args()

    if not args.authorized:
        parser.error("Run only on a network you own or have permission to test. Add --authorized to confirm.")
    try:
        network = validate_network(args.network)
    except ValueError as exc:
        parser.error(str(exc))
    if not 1 <= args.timeout <= 10:
        parser.error("--timeout must be between 1 and 10 seconds")

    try:
        devices = discover(network, args.interface, args.timeout)
    except ImportError:
        print("ERROR: Scapy is not installed. Install with: python -m pip install -r requirements.txt", file=sys.stderr)
        return 2
    except (PermissionError, OSError, RuntimeError) as exc:
        print(f"ERROR: ARP scan could not run: {exc}", file=sys.stderr)
        print("On Windows install Npcap and run PowerShell as Administrator. Check the network interface.", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"ERROR: Scanner failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 4

    payload = {
        "mode": "LIVE_ARP_DISCOVERY",
        "network": str(network),
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
        "device_count": len(devices),
        "devices": devices,
        "limitations": "Only ARP-responding hosts on the local broadcast domain are visible; no device trust decisions are made.",
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"NetGuard | LIVE ARP discovery | {network}")
        print(f"Found {len(devices)} device(s). Results may be incomplete.")
        for device in devices:
            print(f"  IP: {device['ip']:<16} MAC: {device['mac']}")
        if not devices:
            print("No ARP replies. Check Wi-Fi client isolation, adapter selection, Npcap, permissions and subnet.")
        print("Note: hostname availability and Trusted/Unknown classification are planned for later phases.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
