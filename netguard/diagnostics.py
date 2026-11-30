"""Read-only readiness checks for an authorized LAN profile.

Validates settings against actual local IPv4 adapters without sending network
packets. It does not claim the gateway is reachable, Npcap is installed, or
every Wi-Fi client can be discovered. A physical scan is the next step.
"""
from __future__ import annotations

import ipaddress
from typing import Any
from datetime import datetime, timezone

PRIVATE_RANGES = tuple(ipaddress.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))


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

    if not any(network.subnet_of(block) for block in PRIVATE_RANGES) or network.num_addresses > 256:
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
        if str(gateway) == str(active["ip"]):
            report("os_gateway", "Local gateway", "passed",
                   "The selected computer is the configured gateway. Remote gateway reachability is not applicable.")
        elif actual_gateway:
            if str(actual_gateway) == str(gateway):
                report("os_gateway", "Windows default gateway", "passed",
                       f"{actual_gateway} matches the gateway stored in NetGuard.")
            else:
                report("os_gateway", "Windows default gateway", "failed",
                       f"Windows reports gateway {actual_gateway} for this adapter, "
                       f"but NetGuard is set to {gateway}. Confirm the gateway in your network settings.")
        else:
            report("os_gateway", "Default gateway evidence", "not_tested",
                   "No default gateway was confirmed for this adapter. This alone does not prevent local discovery.")
    else:
        adapter_text = selected_name or "automatic"
        reason = ("Several connected adapters match; select exactly one."
                  if len(matching) > 1 else
                  f"No connected adapter matches {network} using {adapter_text}. Check Wi-Fi, adapter and CIDR.")
        report("adapter", "Active network adapter", "failed", reason)

    report("capture", "Device discovery", "not_tested",
           "Discovery is verified by automatic monitoring, not by configuration checks. "
           "Capture permissions, network isolation and device responses may affect coverage.")
    ready = not any(x["status"] == "failed" for x in checks)
    return {
        "configured": True, "ready_to_try_scan": ready,
        "checks": checks,
        "adapter": {"name": active["name"], "ip": active["ip"]} if active else None,
        "network_name": name,
        "message": ("Local settings match this computer. A real scan is still required."
                    if ready else "Fix the reported local network settings before scanning."),
    }


def failure_diagnostic(phase: str, exc: Exception) -> dict[str, str]:
    """Stable, safe operator guidance; raw exception text stays in local logs."""
    message = str(exc).lower()
    if "network identity" in message:
        code, title, action = "NETWORK_IDENTITY", "Network identity unverified", "Check the gateway and select the correct saved network or create a new profile."
    elif phase == "adapter":
        if "more than one" in message or "ambiguous" in message:
            code, title, action = "ADAPTER_AMBIGUOUS", "Multiple matching adapters", "Select exactly one network adapter in Networks."
        else:
            code, title, action = "ADAPTER_UNAVAILABLE", "Configured adapter unavailable", "Reconnect to the intended network and verify the adapter and CIDR."
    elif phase == "router":
        code, title, action = "ROUTER_SOURCE_FAILED", "Router source unavailable", "Verify the router address, authorized SSH access and configuration."
    elif phase == "saving":
        code, title, action = "STORAGE_FAILURE", "Unable to save discovery evidence", "Check free disk space and write access to the local data directory."
    elif "permission" in message or "access is denied" in message or isinstance(exc, PermissionError):
        code, title, action = "CAPTURE_PERMISSION", "Capture permission denied", "Check packet capture permissions and run NetGuard with the required local privileges."
    elif "npcap" in message or "capture support" in message or "winpcap" in message:
        code, title, action = "CAPTURE_DRIVER", "Packet capture unavailable", "Check the installed packet capture driver and restart NetGuard."
    elif "capture adapter" in message or "interface" in message:
        code, title, action = "CAPTURE_INTERFACE", "Capture adapter unavailable", "Reconnect the adapter and verify the selected network in Networks."
    else:
        code, title, action = "DISCOVERY_FAILURE", "Discovery cycle failed", "Check Network readiness and the local application log."
    return {"code":code,"title":title,"action":action}


def with_runtime(readiness: dict, runtime: dict) -> dict:
    """Attach actual recent outcomes, not guesses from configuration."""
    checks = [dict(row) for row in readiness["checks"]]
    if not readiness["configured"]:
        return readiness
    runtime = runtime or {}
    outcome = runtime.get("discovery_sources") or {}
    stamp = outcome.get("at_utc")
    try:
        fresh = 0 <= (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds() < 90
    except (ValueError, TypeError):
        fresh = False
    if fresh:
        for key, title in (("arp","Active device discovery"),("windows","Windows discovery"),("router","Router source"),("gateway","Gateway observation")):
            entry = outcome.get(key)
            if entry:
                checks.append({"key":"runtime_"+key,"title":title,"status":entry["status"],"detail":entry["detail"]})
    else:
        checks.append({"key":"runtime","title":"Recent discovery evidence","status":"not_tested","detail":"No fresh discovery result is available for this network."})
    issue = runtime.get("diagnostic")
    if issue:
        checks.append({"key":"last_failure","title":issue["title"],"status":"failed","detail":issue["action"]})
    if runtime.get("running"):
        checks.append({"key":"progress","title":"Monitoring cycle","status":"not_tested","detail":"Discovery is currently running."})
    degraded = fresh and any(isinstance(entry, dict) and entry.get("status") == "failed" for entry in outcome.values())
    if issue:
        message = "The last discovery attempt failed. Follow the checks below."
    elif degraded:
        message = "Discovery is operating with reduced coverage. Review the failed source."
    elif fresh and readiness["ready_to_try_scan"]:
        message = "Local settings match and recent discovery evidence is available. Full coverage is not guaranteed."
    else:
        message = readiness["message"]
    return {**readiness,"checks":checks,"message":message,"degraded":bool(degraded)}
