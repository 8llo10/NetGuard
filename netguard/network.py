"""Read-only local adapter detection and safe ARP interface selection.

An authorized scan must use an IPv4 network containing the PC's own active
RFC1918 interface. We never infer private routers from arbitrary cloud data.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
import sys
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



def local_infrastructure_identities(
    network: ipaddress.IPv4Network, *,
    gateway: str | None = None, adapter_ip: str | None = None,
) -> tuple[set[str], set[str]]:
    """Identify this PC and the configured gateway, not remote Wi-Fi clients.

    Windows Mobile Hotspot often has no default gateway on its hosted adapter:
    its own 192.168.137.1 address is the gateway for the connected phones.
    Reject it as a client even if Scapy gets a local ARP echo. Also reject
    every physical/virtual MAC belonging to this PC, including adapters whose
    IP changed since a device was stored in SQLite.
    """
    local_ips: set[str] = set()
    local_macs: set[str] = set()
    for candidate in (gateway, adapter_ip):
        if not candidate:
            continue
        try:
            address = ipaddress.IPv4Address(str(candidate))
            if address in network:
                local_ips.add(str(address))
        except ValueError:
            pass
    for addresses in psutil.net_if_addrs().values():
        for item in addresses:
            if item.family == socket.AF_INET:
                try:
                    address = ipaddress.IPv4Address(str(item.address))
                    if address in network:
                        local_ips.add(str(address))
                except ValueError:
                    continue
            elif item.family == psutil.AF_LINK:
                mac = str(item.address or "").strip().lower().replace("-", ":")
                parts = mac.split(":")
                if len(parts) == 6 and all(
                    len(part) == 2 and all(ch in "0123456789abcdef" for ch in part)
                    for part in parts
                ) and mac != "00:00:00:00:00:00":
                    local_macs.add(mac)
    return local_ips, local_macs


def only_remote_clients(
    observations: list[dict[str, Any]], *, local_ips: set[str],
    local_macs: set[str],
) -> list[dict[str, Any]]:
    """Remove infrastructure/self records before saving a scan or raising alerts."""
    return [
        item for item in observations
        if str(item.get("ip") or "") not in local_ips
        and str(item.get("mac") or "").lower().replace("-", ":") not in local_macs
    ]

def windows_ipv4_gateways() -> dict[str, str]:
    """Read Windows IPv4 gateways from local OS settings, no probing or writes.

    A gateway may be absent on Mobile Hotspot host adapters. Missing data is
    left blank rather than substituting the PC IP or another adapter's route.
    """
    if not sys.platform.startswith("win"):
        return {}
    # Constant PowerShell command: never interpolates user input.
    script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Get-NetIPConfiguration -All | ForEach-Object { "
        "$alias = $_.InterfaceAlias; "
        "foreach ($gateway in @($_.IPv4DefaultGateway)) { "
        "if ($gateway -and $gateway.NextHop) { "
        "[pscustomobject]@{ name = $alias; gateway = $gateway.NextHop } "
        "} } } | ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode != 0 or not result.stdout.strip():
        return {}
    try:
        records = json.loads(result.stdout.lstrip("\ufeff"))
    except (ValueError, TypeError):
        return {}
    if isinstance(records, dict):
        records = [records]
    if not isinstance(records, list):
        return {}
    candidates: dict[str, set[str]] = {}
    for item in records:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        address = item.get("gateway")
        if not isinstance(name, str) or not name or not isinstance(address, str):
            continue
        try:
            value = ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError:
            continue
        if value.is_unspecified or value.is_multicast or value.is_loopback:
            continue
        candidates.setdefault(name, set()).add(str(value))
    # If Windows lists multiple distinct gateways for one adapter, do not
    # arbitrarily pick one and silently configure the wrong router.
    return {name: next(iter(values)) for name, values in candidates.items()
            if len(values) == 1}


def adapters_with_gateways(adapters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach only gateways that belong to the *same* active local adapter."""
    gateways = windows_ipv4_gateways() if adapters else {}
    enriched = []
    for item in adapters:
        row = dict(item)
        address = gateways.get(str(item.get("name", "")))
        if address:
            try:
                actual = ipaddress.IPv4Network(str(item["actual_network"]))
                if ipaddress.IPv4Address(address) in actual:
                    row["gateway"] = address
            except (ValueError, KeyError):
                pass
        enriched.append(row)
    return enriched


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
    if len(matches) > 1:
        raise ValueError(
            "More than one active adapter matches this network. "
            "Select an unambiguous adapter in Network Settings; check for multiple IPv4 addresses."
        )
    return matches[0]


def scapy_interface(adapter: dict) -> Any | None:
    """Resolve the capture interface explicitly; never scan another adapter silently."""
    try:
        from scapy.all import conf
    except ImportError as exc:
        raise RuntimeError("Network capture support is unavailable.") from exc

    def matches():
        target = str(adapter["ip"])
        return [iface for iface in conf.ifaces.values()
                if str(getattr(iface, "ip", "")) == target
                or target in getattr(iface, "ips", {}).get(4, [])]

    candidates = matches()
    if not candidates and sys.platform.startswith("win"):
        # Mobile Hotspot adapters may appear after application startup.
        conf.ifaces.reload()
        candidates = matches()
    if len(candidates) != 1:
        raise ValueError("Unable to identify the selected network capture adapter. Check network readiness.")
    return candidates[0]
