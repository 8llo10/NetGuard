"""NetGuard phase 1: authorized, local-network ARP discovery.

Run from an elevated PowerShell terminal on Windows with Npcap installed.
This script does not authorize/reject devices, identify attackers, or block traffic.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import queue
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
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


def interpret_answers(answered: Any, network=None) -> list[dict[str, str | None]]:
    """Validate replies against the original request and local usable subnet."""
    from scapy.all import ARP, Ether

    devices = {}
    for sent, response in answered:
        try:
            if not response.haslayer(ARP) or not sent.haslayer(ARP):
                continue
            layer, request = response[ARP], sent[ARP]
            ip = ipaddress.IPv4Address(str(layer.psrc))
            mac = str(layer.hwsrc).strip().lower()
            if int(layer.op) != 2 or int(request.op) != 1:
                continue
            if str(request.pdst) != str(ip) or str(layer.pdst) != str(request.psrc):
                continue
            if str(layer.hwdst).lower() != str(request.hwsrc).lower():
                continue
            if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
                continue
            if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
                continue
            if network is not None and (ip not in network or ip in (network.network_address, network.broadcast_address)):
                continue
            if response.haslayer(Ether) and str(response[Ether].src).lower() != mac:
                continue
            devices[(str(ip), mac)] = {"ip": str(ip), "mac": mac, "hostname": None}
        except (ValueError, TypeError, AttributeError, IndexError):
            continue
    return sorted(devices.values(), key=lambda d: (ipaddress.IPv4Address(d["ip"]), d["mac"]))


def _probe_once(
    network: ipaddress.IPv4Network, interface: str | None, timeout: float
) -> list[dict[str, str | None]]:
    """One bounded, interface-bound ARP sweep of usable local hosts."""
    from scapy.all import ARP, Ether, srp, conf
    from scapy.interfaces import resolve_iface

    nic = resolve_iface(interface) if interface is not None else conf.iface
    addresses = set()
    for value in [getattr(nic, "ip", None), *getattr(nic, "ips", {}).get(4, [])]:
        try:
            ip = ipaddress.IPv4Address(str(value))
            if ip in network and ip not in (network.network_address, network.broadcast_address):
                addresses.add(str(ip))
        except ValueError:
            continue
    source_mac = str(getattr(nic, "mac", "") or "").lower()
    if (len(addresses) != 1 or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", source_mac)
            or source_mac == "00:00:00:00:00:00" or int(source_mac[:2],16) & 1):
        raise ValueError("Unable to bind the selected capture adapter to one valid local IPv4 and MAC address.")
    source_ip = next(iter(addresses))
    targets = [str(ip) for ip in network.hosts() if str(ip) != source_ip]
    if not targets:
        return []
    packet = Ether(dst="ff:ff:ff:ff:ff:ff", src=source_mac) / ARP(
        pdst=targets, psrc=source_ip, hwsrc=source_mac)
    # Multi-response capture preserves competing replies to the same IP.
    # A short inter-packet delay limits the burst on consumer Wi-Fi.
    answered, _ = srp(packet, iface=nic, timeout=timeout, retry=0, verbose=False, multi=True, inter=0.005)
    return interpret_answers(answered, network)


def discover(
    network: ipaddress.IPv4Network, interface: str | None,
    timeout: float, passes: int = 3
) -> list[dict[str, Any]]:
    """Union real ARP replies from several sweeps, avoiding a single-sweep undercount.

    A missing response is NOT proof the device disconnected. This is not an
    inventory of all devices connected to a router.
    """
    network = validate_network(str(network))
    if not 0.5 <= timeout <= 10:
        raise ValueError("timeout must be between 0.5 and 10 seconds")
    if not 1 <= passes <= 5:
        raise ValueError("passes must be between 1 and 5")

    observed: dict[tuple[str, str], dict[str, Any]] = {}
    for sweep in range(passes):
        batch = _probe_once(network, interface, timeout)
        seen_this_sweep: set[tuple[str, str]] = set()
        for device in batch:
            ip, mac = str(device["ip"]), str(device["mac"]).lower()
            key = (ip, mac)
            if key in seen_this_sweep:
                continue
            seen_this_sweep.add(key)
            if key not in observed:
                observed[key] = {
                    "ip": ip, "mac": mac, "hostname": None,
                    "arp_passes_seen": 0,
                }
            observed[key]["arp_passes_seen"] += 1
        if sweep + 1 < passes:
            time.sleep(0.4)
    return sorted(
        observed.values(),
        key=lambda device: ipaddress.IPv4Address(str(device["ip"])),
    )



def resolve_windows_netbios(ip: str, timeout: float = 1.5) -> str | None:
    """Try Windows NetBIOS name-table lookup for a peer (no ports or credentials)."""
    if not sys.platform.startswith("win"):
        return None
    try:
        result = subprocess.run(
            ["nbtstat", "-A", ip],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0:
        return None
    # NetBIOS <00> UNIQUE and <20> UNIQUE are machine names; GROUP is not.
    entries = re.findall(
        r"^\s*([A-Za-z0-9_.-]{1,15})\s+<(00|20)>\s+UNIQUE\b",
        result.stdout, flags=re.IGNORECASE | re.MULTILINE,
    )
    if not entries:
        return None
    return (next((name for name, kind in entries if kind == "00"), entries[0][0])).strip()


def resolve_hostnames(devices: list[dict[str, Any]], timeout: float = 5.0) -> list[str | None]:
    """Best effort: local PC name, reverse DNS, then Windows NetBIOS.

    All lookups have bounded time and do not scan the Internet.
    """
    results: list[str | None] = [None] * len(devices)
    tasks: queue.Queue[tuple[int, str]] = queue.Queue()

    # On Windows the local PC often has no reverse-DNS entry at home.
    try:
        local_name = socket.gethostname()
        local_ips = {
            entry[4][0]
            for entry in socket.getaddrinfo(local_name, None, family=socket.AF_INET)
        }
    except (OSError, UnicodeError, ValueError):
        local_name, local_ips = None, set()

    for i, device in enumerate(devices):
        ip = str(device["ip"])
        if local_name and ip in local_ips:
            results[i] = local_name[:255]
        else:
            tasks.put((i, ip))

    def worker() -> None:
        while True:
            try:
                index, ip = tasks.get_nowait()
            except queue.Empty:
                return
            try:
                try:
                    hostname = socket.gethostbyaddr(ip)[0].rstrip(".").strip()
                except (OSError, UnicodeError, ValueError):
                    hostname = None
                if not hostname or hostname == ip:
                    hostname = resolve_windows_netbios(ip)
                if hostname and hostname != ip:
                    results[index] = hostname[:255]
            finally:
                tasks.task_done()

    workers = [threading.Thread(target=worker, daemon=True) for _ in range(min(8, tasks.qsize()))]
    for thread in workers:
        thread.start()
    deadline = time.monotonic() + timeout
    for thread in workers:
        thread.join(timeout=max(0.0, deadline - time.monotonic()))
    return list(results)


def vendor_for_mac(mac: str) -> str | None:
    """Look up vendor using Scapy's *offline* OUI database; no vendor guessing."""
    try:
        if int(mac.split(":")[0], 16) & 0x02:  # locally administered / randomized
            return None
        from scapy.config import conf

        short_name, full_name = conf.manufdb.lookup(mac)
        for candidate in (full_name, short_name):
            if candidate and str(candidate).lower() not in {mac.lower(), "unknown", ""}:
                return str(candidate)
    except (ValueError, IndexError, AttributeError, ImportError, TypeError):
        pass
    return None


def guess_device_type(hostname: str | None) -> str | None:
    """Conservative *guess* based on hostname only; not a verified device type."""
    if not hostname:
        return None
    name = hostname.lower()
    rules = (
        (r"printer|laserjet|deskjet|epson|brother", "Printer"),
        (r"iphone|android|galaxy|pixel|smartphone|ipad|tablet|phone", "Phone / Tablet"),
        (r"router|gateway|access.point|\bap[-_.]|switch", "Network Device"),
        (r"camera|webcam|ipcam", "Camera"),
        (r"smart.tv|\btv[-_.]|chromecast|roku", "Smart TV / Media"),
        (r"desktop|laptop|notebook|macbook|workstation|\bpc[-_.]", "Computer"),
    )
    for pattern, value in rules:
        if re.search(pattern, name):
            return value
    return None


def load_labels(path: str | None) -> dict[str, dict[str, str]]:
    """Optional private JSON labels, matched by MAC (not changing IP)."""
    if path is None:
        return {}
    try:
        content = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read device labels file: {exc}") from exc
    if not isinstance(content, dict) or not isinstance(content.get("devices"), dict):
        raise ValueError('Labels file must contain a "devices" object keyed by MAC address.')
    labels: dict[str, dict[str, str]] = {}
    for mac, details in content["devices"].items():
        if not isinstance(mac, str) or not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac):
            raise ValueError("Each device label key must be a valid MAC address.")
        if not isinstance(details, dict):
            raise ValueError("Each device label must be an object.")
        labels[mac.lower()] = {}
        for key in ("name", "device_type", "owner"):
            value = details.get(key)
            if value is not None:
                if not isinstance(value, str) or not 0 < len(value.strip()) <= 100:
                    raise ValueError(f"Device label {key} must be non-empty text up to 100 characters.")
                labels[mac.lower()][key] = value.strip()
    return labels


def enrich_devices(devices: list[dict[str, Any]], labels: dict[str, dict[str, str]]) -> list[dict[str, Any]]:
    """Best-effort DNS and offline OUI enrichment, plus verified manual labels."""
    hostnames = resolve_hostnames(devices)
    enriched = []
    for device, hostname in zip(devices, hostnames):
        mac = str(device["mac"]).lower()
        manual = labels.get(mac, {})
        guessed_type = guess_device_type(hostname)
        enriched.append({
            "ip": device["ip"],
            "mac": mac,
            "arp_passes_seen": device.get("arp_passes_seen", 1),
            "hostname": hostname,
            "device_name": manual.get("name") or hostname,
            "manufacturer": vendor_for_mac(mac),
            "device_type": manual.get("device_type") or guessed_type,
            "device_type_source": "manual" if manual.get("device_type") else ("hostname_guess" if guessed_type else None),
            "owner": manual.get("owner"),
            "name_source": "manual" if manual.get("name") else ("network_lookup" if hostname else None),
        })
    return enriched

def main() -> int:
    parser = argparse.ArgumentParser(description="NetGuard: authorized LAN device discovery using Scapy ARP")
    parser.add_argument("--network", required=True, help="Your authorized LAN CIDR, e.g. 192.168.1.0/24")
    parser.add_argument("--authorized", action="store_true", help="Confirm you have permission to scan this network")
    parser.add_argument("--interface", default=None, help="Optional network interface name if your computer has multiple adapters")
    parser.add_argument("--timeout", type=float, default=3.0, help="Response timeout in seconds (1–10)")
    parser.add_argument("--passes", type=int, default=3, help="ARP sweeps to combine (1–5; default 3)")
    parser.add_argument("--labels", default=None, help="Optional private JSON file mapping MAC to verified name, type, owner")
    parser.add_argument("--json", action="store_true", help="Print results as JSON (do not publish real IP/MAC values)")
    args = parser.parse_args()

    if not args.authorized:
        parser.error("Run only on a network you own or have permission to test. Add --authorized to confirm.")
    try:
        network = validate_network(args.network)
        labels = load_labels(args.labels)
    except ValueError as exc:
        parser.error(str(exc))
    if not 1 <= args.timeout <= 10:
        parser.error("--timeout must be between 1 and 10 seconds")
    if not 1 <= args.passes <= 5:
        parser.error("--passes must be between 1 and 5")

    try:
        discovered = discover(network, args.interface, args.timeout, passes=args.passes)
        devices = enrich_devices(discovered, labels)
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
        "arp_passes": args.passes,
        "devices": devices,
        "limitations": "Only ARP-responding LAN devices are visible. Names may be unavailable, device type may be guessed. No trust decisions or blocking are performed.",
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"NetGuard | LIVE ARP discovery | {network}")
        print(f"Found {len(devices)} unique IP/MAC pairs across {args.passes} ARP sweeps. Results may be incomplete.")
        for device in devices:
            print(f"IP: {device['ip']} | MAC: {device['mac']} | Responded: {device['arp_passes_seen']}/{args.passes} passes")
            print(f"  Name: {device['device_name'] or 'Unknown'} | Type: {device['device_type'] or 'Unknown'} | Manufacturer: {device['manufacturer'] or 'Unknown'} | Owner: {device['owner'] or 'Unknown'}")
            if device["device_type_source"] == "hostname_guess":
                print("  Type is a hostname-based guess, not verified.")
        if not devices:
            print("No ARP replies. Check Wi-Fi client isolation, adapter selection, Npcap, permissions and subnet.")
        print("Device names/types may remain Unknown. Trust classification and the web app come later.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
