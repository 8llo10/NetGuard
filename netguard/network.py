"""Read-only local adapter detection and safe ARP interface selection.

An authorized scan must use an IPv4 network containing the PC's own active
RFC1918 interface. We never infer private routers from arbitrary cloud data.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Any

import psutil

from scanner.arp_scan import ALLOWED_PRIVATE_RANGES


def active_ipv4_adapters() -> list[dict[str, Any]]:
    """Local system facts only; no packets, DNS queries or remote calls."""
    stats = psutil.net_if_stats()
    found: list[dict[str, Any]] = []
    for name, addresses in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for address in addresses:
            if address.family != socket.AF_INET or not address.netmask:
                continue
            try:
                endpoint = ipaddress.IPv4Interface(
                    f"{address.address}/{address.netmask}"
                )
            except ValueError:
                continue
            ip = endpoint.ip
            if not any(ip in block for block in ALLOWED_PRIVATE_RANGES):
                continue
            if ip == endpoint.network.network_address or ip == endpoint.network.broadcast_address:
                continue
            # Network /23 or wider is a larger real LAN. Suggest only /24 around
            # the local computer for this bounded MVP; do not claim full coverage.
            proposed = endpoint.network
            limited = proposed.num_addresses > 256
            if limited:
                proposed = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            found.append({
                "name": name,
                "ip": str(ip),
                "network": str(proposed),
                "actual_network": str(endpoint.network),
                "subnet_mask": str(endpoint.network.netmask),
                "limited": limited,
            })
    return sorted(found, key=lambda a: (a["name"].lower(), a["ip"]))


def scan_adapter(network: ipaddress.IPv4Network, preferred: str | None = None) -> dict:
    """Reject targets that cannot be reached on the current local IPv4 LAN.

    The selected interface (if specified) must contain a local address inside
    the subnet being probed. A disconnected/stale Wi-Fi adapter is not valid.
    """
    devices = active_ipv4_adapters()
    matches = [
        device for device in devices
        if ipaddress.IPv4Address(device["ip"]) in network
        and network.subnet_of(ipaddress.IPv4Network(device["actual_network"]))
    ]
    if preferred:
        matches = [a for a in matches if a["name"] == preferred]
    if not matches:
        available = ", ".join(
            f"{a['name']}: {a['ip']} ({a['network']})" for a in devices
        ) or "none"
        raise ValueError(
            f"Configured network {network} does not match an active local "
            f"network adapter{f' named {preferred!r}' if preferred else ''}. "
            f"Active adapters: {available}. Check Wi-Fi connection and CIDR."
        )
    if len(matches) > 1 and not preferred:
        raise ValueError(
            "More than one active adapter matches this network. "
            "Select the intended adapter in Network Settings."
        )
    return matches[0]


def scapy_interface(adapter: dict) -> Any | None:
    """Use an interface whose Scapy IPv4 matches Windows' real adapter IP.

    Returning None is Scapy's automatic route selection; if Npcap is missing,
    Scapy will report that error rather than claiming devices were found.
    """
    try:
        from scapy.all import conf
    except ImportError:
        return None
    for iface in conf.ifaces.values():
        if str(getattr(iface, "ip", "")) == adapter["ip"]:
            return iface
    return None
