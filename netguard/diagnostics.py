"""Read-only readiness checks for an authorized LAN profile.

Validates settings against actual local IPv4 adapters without sending network
packets. It does not claim the gateway is reachable, Npcap is installed, or
every Wi-Fi client can be discovered. A physical scan is the next step.
"""
from __future__ import annotations

import ipaddress
from typing import Any


def assess_profile(profile: dict | None, adapters: list[dict[str, Any]]) -> dict[str, Any]:
    checks: list[dict[str, str]] = []

    def report(key: str, title: str, status: str, detail: str) -> None:
        checks.append({"key": key, "title": title, "status": status, "detail": detail})

    if not profile:
        return {
            "configured": False, "ready_to_try_scan": False, "checks": [],
            "adapter": None, "network_name": None,
            "message": "Add an authorized network profile first.",
        }

    name = str(profile["name"])
    try:
        network = ipaddress.IPv4Network(str(profile["network"]), strict=True)
        gateway = ipaddress.IPv4Address(str(profile["gateway"]))
    except ValueError:
        report("address", "Network addresses", "failed",
               "Configured network or gateway is not a valid IPv4 address.")
        return {
            "configured": True, "ready_to_try_scan": False, "checks": checks,
            "adapter": None, "network_name": name,
            "message": "Correct the IPv4 network and gateway.",
        }

    if not network.is_private or network.num_addresses > 256:
        report("subnet", "Scan range", "failed",
               "Select an authorized private IPv4 network with up to 256 addresses.")
    else:
        report("subnet", "Scan range", "passed",
               f"{network} · subnet mask {network.netmask}. A scan is limited to this range.")

    if gateway in network and gateway not in (network.network_address, network.broadcast_address):
        report("gateway", "Gateway configuration", "passed",
               f"{gateway} is within the configured subnet; reachability has NOT been tested.")
    else:
        report("gateway", "Gateway configuration", "failed",
               f"{gateway} must be a usable address inside {network}.")

    selected_name = str(profile.get("interface") or "").strip()
    matching = []
    for adapter in adapters:
        try:
            host = ipaddress.IPv4Address(str(adapter["ip"]))
            actual = ipaddress.IPv4Network(str(adapter["actual_network"]))
        except (KeyError, ValueError):
            continue
        if host in network and network.subnet_of(actual):
            matching.append(adapter)
    if selected_name:
        matching = [item for item in matching if item["name"] == selected_name]

    active = matching[0] if len(matching) == 1 else None
    if active:
        report("adapter", "Active network adapter", "passed",
               f"{active['name']} · host {active['ip']} · actual subnet {active['actual_network']}.")
        actual_gateway = active.get("gateway")
        if actual_gateway:
            if str(actual_gateway) == str(gateway):
                report("os_gateway", "Windows default gateway", "passed",
                       f"{actual_gateway} matches the gateway stored in NetGuard.")
            else:
                report("os_gateway", "Windows default gateway", "failed",
                       f"Windows reports gateway {actual_gateway} for this adapter, "
                       f"but NetGuard is set to {gateway}. Confirm the gateway in your network settings.")
    else:
        adapter_text = selected_name or "automatic"
        reason = ("Several connected adapters match; select exactly one."
                  if len(matching) > 1 else
                  f"No connected adapter matches {network} using {adapter_text}. Check Wi-Fi, adapter and CIDR.")
        report("adapter", "Active network adapter", "failed", reason)

    report("capture", "Device discovery", "not_tested",
           "Discovery is verified by automatic monitoring, not by configuration checks. "
           "Capture permissions, network isolation and device responses may affect coverage.")
    ready = all(x["status"] == "passed" for x in checks if x["key"] != "capture")
    return {
        "configured": True, "ready_to_try_scan": ready,
        "checks": checks,
        "adapter": {"name": active["name"], "ip": active["ip"]} if active else None,
        "network_name": name,
        "message": ("Local settings match this computer. A real scan is still required."
                    if ready else "Fix the reported local network settings before scanning."),
    }
