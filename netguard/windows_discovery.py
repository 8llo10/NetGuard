"""Read-only Windows discovery sources, scoped to the selected IPv4 adapter."""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import sys
from typing import Any

# All arguments are validated IPv4 strings, passed as data through the environment.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $env:NETGUARD_ADAPTER_IP)
if ($addresses.Count -ne 1) { throw 'Adapter is ambiguous or unavailable' }
$index = $addresses[0].InterfaceIndex
$neighbors = @()
try {
  $neighbors = @(Get-NetNeighbor -InterfaceIndex $index -AddressFamily IPv4 -State Reachable |
    ForEach-Object { @{ip=$_.IPAddress; mac=$_.LinkLayerAddress} })
} catch {}
$clients = @()
$hotspot = $false
try {
  $nic = Get-NetAdapter -InterfaceIndex $index -IncludeHidden
  # Only the hosted Wi-Fi Direct interface, not the upstream Wi-Fi adapter.
  if ($env:NETGUARD_ADAPTER_IP -eq $env:NETGUARD_GATEWAY -and
      $nic.InterfaceDescription -match 'Wi-Fi Direct Virtual Adapter') {
    $null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType=WindowsRuntime]
    $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime]
    $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
    if ($null -ne $profile) {
      $manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
      if ([string]$manager.TetheringOperationalState -eq 'On') {
        $clients = @($manager.GetTetheringClients() | ForEach-Object {
          @{mac=$_.MacAddress; hosts=@($_.HostNames | ForEach-Object { $_.CanonicalName })}
        })
        $hotspot = $true
      }
    }
  }
} catch {}
@{neighbors=$neighbors; clients=$clients; hotspot=$hotspot} | ConvertTo-Json -Depth 5 -Compress
"""


def _mac(value: Any) -> str | None:
    mac = str(value or "").strip().lower().replace("-", ":")
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
        return None
    if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return None
    return mac


def _ip(value: Any, network: ipaddress.IPv4Network) -> str | None:
    try:
        ip = ipaddress.IPv4Address(str(value))
    except ValueError:
        return None
    if ip not in network or ip in (network.network_address, network.broadcast_address):
        return None
    return str(ip)


def parse_windows_evidence(payload: dict, network: ipaddress.IPv4Network) -> list[dict]:
    """Only reachable neighbor entries or current tethering clients are evidence."""
    records = []
    neighbors: dict[str, set[str]] = {}
    for row in payload.get("neighbors") or []:
        if not isinstance(row, dict):
            continue
        mac, ip = _mac(row.get("mac")), _ip(row.get("ip"), network)
        if mac and ip:
            neighbors.setdefault(mac, set()).add(ip)
            records.append({"mac": mac, "ip": ip, "evidence": "WINDOWS_NEIGHBOR"})
    if payload.get("hotspot") is True:
        for row in payload.get("clients") or []:
            if not isinstance(row, dict):
                continue
            mac = _mac(row.get("mac"))
            if not mac:
                continue
            hosts = row.get("hosts") or []
            ips = {ip for host in hosts if (ip := _ip(host, network))}
            if not ips:
                ips = neighbors.get(mac, set())
            records.append({"mac": mac, "ip": next(iter(ips)) if len(ips) == 1 else None,
                            "evidence": "WINDOWS_HOTSPOT"})
    return records


class WindowsEvidence(list):
    """List-compatible results with explicit successful hotspot enumeration."""
    def __init__(self, records=(), *, hotspot_complete=False):
        super().__init__(records)
        self.hotspot_complete = hotspot_complete


def read_windows_evidence(adapter: dict, network: ipaddress.IPv4Network,
                          gateway: str) -> list[dict]:
    if not sys.platform.startswith("win"):
        return WindowsEvidence()
    import os
    env = dict(os.environ, NETGUARD_ADAPTER_IP=str(ipaddress.IPv4Address(adapter["ip"])),
               NETGUARD_GATEWAY=str(ipaddress.IPv4Address(gateway)))
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
            env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=7, check=False,
        )
        if result.returncode != 0:
            return WindowsEvidence()
        payload = json.loads(result.stdout.lstrip("\ufeff"))
        if not isinstance(payload, dict):
            return WindowsEvidence()
        clients = payload.get("clients")
        complete = (payload.get("hotspot") is True and isinstance(clients, list)
                    and all(isinstance(row, dict) and _mac(row.get("mac")) for row in clients))
        return WindowsEvidence(parse_windows_evidence(payload, network), hotspot_complete=complete)
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        return WindowsEvidence()
