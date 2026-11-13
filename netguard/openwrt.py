"""Read-only, key-authenticated OpenWrt hostapd integration.

Only supported when user opts into OpenWrt SSH mode for an authorized LAN.
Host-key verification is mandatory; no router passwords or private keys stored.
A successful complete hostapd snapshot is authoritative only for AP Wi-Fi
stations on THIS router. It is not a universal wired/mesh/router protocol.
"""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from datetime import datetime, timezone
from typing import Any

from netguard.inventory import normalize_mac
from netguard.network import scan_adapter

INTERFACE = re.compile(r"^[a-zA-Z0-9_.-]{1,40}$")
USERNAME = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$")
STA_CONNECTED = re.compile(
    r"\bAP-STA-(CONNECTED|DISCONNECTED)\s+([0-9a-fA-F:]{17})\b"
)
MAX_STATIONS = 1024


def validate_openwrt_profile(profile: dict) -> tuple[str, str, int]:
    network = ipaddress.IPv4Network(str(profile["network"]), strict=True)
    host = ipaddress.IPv4Address(str(profile["gateway"]))
    if not network.is_private or network.num_addresses > 256 or host not in network:
        raise ValueError("OpenWrt router must belong to the selected authorized local subnet.")
    user = str(profile.get("ssh_user") or "root")
    if not USERNAME.fullmatch(user):
        raise ValueError("Invalid OpenWrt SSH username.")
    try:
        port = int(profile.get("ssh_port") or 22)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid OpenWrt SSH port.") from exc
    if port < 1 or port > 65535:
        raise ValueError("Invalid OpenWrt SSH port.")
    return str(host), user, port


def ssh_args(profile: dict, command: str) -> list[str]:
    host, user, port = validate_openwrt_profile(profile)
    return [
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=4", "-o", "NumberOfPasswordPrompts=0",
        "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=1",
        "-p", str(port), f"{user}@{host}", command,
    ]


def router_command(profile: dict, command: str, *, timeout: int = 9) -> str:
    # Require a matching actual local adapter. Never probe arbitrary remote CIDRs.
    subnet = ipaddress.IPv4Network(profile["network"])
    scan_adapter(subnet, profile.get("interface") or None)
    try:
        result = subprocess.run(
            ssh_args(profile, command), capture_output=True,
            text=True, timeout=timeout, check=False,
            encoding="utf-8", errors="replace",
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        raise ConnectionError("OpenWrt SSH unavailable or timed out. Check the Windows SSH client and router connection.") from exc
    if result.returncode != 0:
        # Never expose SSH error output containing arbitrary router messages.
        raise ConnectionError(
            "OpenWrt SSH command failed. Check SSH key, host-key trust, "
            "router permissions and installed ubus/hostapd tools."
        )
    return result.stdout


def parse_interfaces(output: str) -> list[str]:
    interfaces = []
    for raw in output.splitlines():
        item = raw.strip()
        if item.startswith("hostapd.") and INTERFACE.fullmatch(item) and item not in interfaces:
            interfaces.append(item)
    if not interfaces:
        raise ValueError("No OpenWrt hostapd AP objects found on this router.")
    if len(interfaces) > 24:
        raise ValueError("Unusually large OpenWrt AP interface list.")
    return interfaces


def parse_neighbors(output: str, network: str) -> dict[str, str]:
    """Only use real IPv4 neighbor mappings inside this configured subnet."""
    subnet = ipaddress.IPv4Network(network)
    neighbors = {}
    for line in output.splitlines():
        match = re.match(
            r"^\s*(\d+\.\d+\.\d+\.\d+)\b.*?\blladdr\s+([0-9A-Fa-f:]{17})\b", line
        )
        if not match:
            continue
        try:
            ip = ipaddress.IPv4Address(match.group(1))
            mac = normalize_mac(match.group(2))
        except ValueError:
            continue
        if ip in subnet:
            neighbors[mac] = str(ip)
    return neighbors


def parse_clients(response: str, iface: str, neighbor_ips: dict[str, str]) -> dict[str, dict]:
    if len(response) > 2_000_000:
        raise ValueError("Excessively large OpenWrt client response.")
    try:
        document = json.loads(response)
    except ValueError as exc:
        raise ValueError("OpenWrt hostapd returned invalid JSON.") from exc
    clients = document.get("clients") if isinstance(document, dict) else None
    if not isinstance(clients, dict):
        raise ValueError("OpenWrt hostapd get_clients is unavailable or has unexpected format.")
    observed = {}
    for raw_mac, values in clients.items():
        if not isinstance(values, dict):
            continue
        try:
            mac = normalize_mac(str(raw_mac))
        except ValueError:
            continue
        # hostapd lists an associated STA even before a DHCP lease. Do not
        # require IP and never fabricate 0.0.0.0 or map another device's IP.
        if not (values.get("assoc") is True or values.get("authorized") is True):
            continue
        observed[mac] = {
            "mac": mac, "ip": neighbor_ips.get(mac), "ap_interface": iface,
            "authenticated": values.get("authorized") is True,
        }
    return observed


def read_associated_clients(profile: dict) -> list[dict[str, Any]]:
    """Read connected Wi-Fi stations *directly* from OpenWrt hostapd ubus."""
    interfaces = parse_interfaces(router_command(profile, "ubus list 'hostapd.*'"))
    # Reading incomplete snapshots may create fake disconnects, so fail the
    # entire read if any access point object errors or cannot be parsed.
    # Neighbor lookups are optional enrichment: a phone may associate
    # before DHCP/ARP. Failure to read IP hints must not hide the real AP
    # association list. get_clients remains mandatory and fail-closed.
    try:
        neighbors = parse_neighbors(
            router_command(profile, "ip -4 neigh show"), profile["network"]
        )
    except (ConnectionError, ValueError):
        neighbors = {}
    stations: dict[str, dict] = {}
    for iface in interfaces:
        if not INTERFACE.fullmatch(iface):
            raise ValueError("Invalid AP object name.")
        clients = parse_clients(
            router_command(profile, f"ubus call {iface} get_clients"),
            iface, neighbors,
        )
        for mac, client in clients.items():
            if mac in stations:
                stations[mac]["ap_interface"] += ", " + iface
            else:
                stations[mac] = client
        if len(stations) > MAX_STATIONS:
            raise ValueError("Too many AP stations returned.")
    return list(stations.values())


def parse_hostapd_event(line: str) -> dict | None:
    """Only actual hostapd AP association/disassociation log events."""
    match = STA_CONNECTED.search(line)
    if not match:
        return None
    try:
        mac = normalize_mac(match.group(2))
    except ValueError:
        return None
    iface_match = re.search(r"\b([a-zA-Z0-9_.-]{1,40}):\s+AP-STA-", line)
    return {
        "mac": mac,
        "event_type": "CONNECTED" if match.group(1) == "CONNECTED" else "DISCONNECTED",
        "ap_interface": iface_match.group(1) if iface_match else None,
        # Time is when NetGuard received this event, not claimed AP clock time.
        "received_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "HOSTAPD_LIVE_LOG",
    }


def event_stream_command(profile: dict) -> list[str]:
    # Remote command prints only newly received events. No user-supplied shell
    # input. The caller launches with Popen and reads stream while monitored.
    return ssh_args(profile, "logread -f -n 0")
