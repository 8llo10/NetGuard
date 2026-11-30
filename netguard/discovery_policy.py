"""Bounded discovery policy for authorized local networks.

Keep scan scheduling and evidence filtering independent of HTTP and storage.
A missed response is not a disconnection; presence is evaluated by inventory.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from netguard.network import only_remote_clients


@dataclass(frozen=True)
class DiscoveryPlan:
    passes: int
    timeout: float

    @classmethod
    def for_cycle(cls, *, rapid: bool, passes: int, timeout: float) -> DiscoveryPlan:
        # Two independent sweeps mitigate intermittent wireless responses.
        # The worker lock prevents overlapping cycles.
        # Automatic cycles must not sacrifice discovery quality simply because
        # the browser is closed. The scheduler skips overlapping cycles.
        return cls(passes, timeout)


@dataclass(frozen=True)
class ClientScope:
    """Infrastructure addresses are excluded consistently at ingestion."""
    local_ips: set[str]
    local_macs: set[str]

    def filter(self, observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return only_remote_clients(
            observations, local_ips=self.local_ips, local_macs=self.local_macs
        )
