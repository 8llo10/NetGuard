"""Optional imported router connected-clients snapshot.

This is NOT a live router API. The JSON must be created/exported by an authorized
admin from a router's connected-clients screen. Never use a DHCP lease alone
as proof of current connectivity.
"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from .inventory import normalize_mac


def load_router_snapshot(path: str, network: str, *, allowed_root=None) -> list[dict[str, Any]]:
    source = Path(path).resolve(strict=True)
    if (allowed_root is not None and not source.is_relative_to(Path(allowed_root).resolve())) or not source.is_file() or source.suffix.lower() != ".json":
        raise ValueError("Select a JSON report inside the private results directory.")
    with source.open("rb") as handle:
        raw = handle.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("Router report is too large.")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("clients"), list):
        raise ValueError("Router snapshot must contain a clients list.")
    captured = doc.get("captured_at_utc")
    if not isinstance(captured, str):
        raise ValueError("Router snapshot must have captured_at_utc in ISO UTC format.")
    try:
        timestamp = datetime.fromisoformat(captured.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid router snapshot timestamp.") from exc
    if timestamp.tzinfo is None:
        raise ValueError("Router snapshot timestamp needs a UTC offset.")
    delta = datetime.now(timezone.utc) - timestamp.astimezone(timezone.utc)
    if delta > timedelta(minutes=10) or delta < timedelta(seconds=0):
        raise ValueError("Router snapshot must be recent (within 10 minutes).")
    cidr = ipaddress.IPv4Network(network)
    output: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in doc["clients"]:
        if not isinstance(item, dict) or type(item.get("connected")) is not bool:
            raise ValueError("Each router client must explicitly set connected true or false.")
        if not item["connected"]:
            continue
        ip = str(ipaddress.IPv4Address(item["ip"]))
        mac = normalize_mac(str(item["mac"]))
        if ipaddress.IPv4Address(ip) not in cidr:
            raise ValueError("Router client IP is outside approved subnet.")
        if mac in seen:
            continue
        seen.add(mac)
        name = item.get("name")
        if name is not None and (not isinstance(name, str) or len(name) > 255):
            raise ValueError("Router client name must be text up to 255 characters.")
        output.append({"ip": ip, "mac": mac, "name": name.strip() or None if name else None,
                       "captured_at_utc": timestamp.astimezone(timezone.utc).isoformat(timespec="seconds")})
    return output
