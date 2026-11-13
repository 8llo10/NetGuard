"""Authorized LAN scanning and state, independent from Flask request lifecycle."""
from __future__ import annotations

import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.arp_scan import discover, enrich_devices, validate_network
from netguard.inventory import connect, ingest_scan
from netguard.profiles import active_profile, open_profiles
from netguard.router_snapshot import load_router_snapshot
from netguard.network import scan_adapter, scapy_interface


def active_router(app) -> dict | None:
    with closing(open_profiles(str(Path(app.config["PROFILES_DB"])))) as con:
        return active_profile(con)


def device_database(app, router: dict | None = None) -> Path:
    if router is None:
        router = active_router(app)
    if router:
        return Path(app.config["DATA_DIR"]) / f"router_{router['id']}.sqlite3"
    return Path(app.config["DATA_DIR"]) / "netguard.sqlite3"


def utc_stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ScanManager:
    def __init__(self, app):
        self.app = app
        self._state_lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._maintenance = False
        self._last_attempt: str | None = None
        self._last_success: str | None = None
        self._running = False
        self._last_error: str | None = None
        self._last_finished: str | None = None
        self._last_scan_id: int | None = None
        self._stop = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self.monitor_enabled = False
        self.interval_seconds: int | None = None

    def state(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "running": self._running,
                "last_error": self._last_error,
                "last_finished_utc": self._last_finished,
                "last_scan_id": self._last_scan_id,
                "last_attempt_utc": self._last_attempt,
                "last_success_utc": self._last_success,
                "reset_in_progress": self._maintenance,
                "monitor_enabled": self.monitor_enabled,
                "monitor_interval_seconds": self.interval_seconds,
            }

    def scan_once(self, *, rapid: bool = False) -> dict[str, Any]:
        """A single explicit scan. Tests mock the ARP adapter; no fake results."""
        router = active_router(self.app)
        if not router:
            raise ValueError("Add a router/network profile in Settings before scanning.")
        subnet = validate_network(router["network"])
        if str(subnet) != router["network"]:
            raise ValueError("Invalid configured subnet.")
        if router["mode"] == "snapshot":
            path = router["snapshot_path"]
            if not path:
                raise ValueError("Router snapshot path is not configured.")
            # A snapshot is imported evidence, never an automatic live API.
            router_clients = load_router_snapshot(path, str(subnet))
        else:
            router_clients = []

        # Require an actual connected local interface; no remote CIDR probes.
        adapter = scan_adapter(subnet, router.get("interface") or None)
        selected_iface = scapy_interface(adapter)  # None means Scapy route auto-select
        # Quick-monitor scans are deliberately bounded: one broadcast ARP
        # sweep, not three full sweeps every ten seconds. UI polling is
        # independent and happens once per second.
        passes = 1 if rapid else int(self.app.config["SCAN_PASSES"])
        timeout = min(1.5, float(self.app.config["SCAN_TIMEOUT"])) if rapid else float(self.app.config["SCAN_TIMEOUT"])
        found = discover(subnet, selected_iface, timeout, passes)
        arp_devices = enrich_devices(found, labels={})
        with closing(connect(str(device_database(self.app, router)))) as con:
            scan_id, observed = ingest_scan(
                con, str(subnet), arp_devices, router_clients,
                passes=passes,
            )
            new_alerts = con.execute(
                "SELECT COUNT(*) FROM alerts WHERE scan_id=?", (scan_id,)
            ).fetchone()[0]
        return {
            "scan_id": scan_id, "arp_count": len(arp_devices),
            "router_snapshot_count": len(router_clients),
            "observed_count": len(observed),
            "new_alerts": new_alerts, "at_utc": utc_stamp(),
        }

    def start_scan(self, *, rapid: bool = False) -> bool:
        with self._state_lock:
            if self._running or self._maintenance:
                return False
            self._running = True
            self._last_attempt = utc_stamp()
            self._last_error = None

        def worker():
            try:
                # Hold an exclusive lock during the entire scan/write. A reset
                # cannot race with a live database insert.
                with self._scan_lock:
                    with self._state_lock:
                        if self._maintenance:
                            return
                    result = self.scan_once(rapid=rapid)
                    with self._state_lock:
                        self._last_scan_id = result["scan_id"]
                        self._last_finished = result["at_utc"]
                        self._last_success = result["at_utc"]
            except Exception as exc:
                with self._state_lock:
                    self._last_error = f"{type(exc).__name__}: {exc}"
                    self._last_finished = utc_stamp()
                self.app.logger.exception("Network scan failed")
            finally:
                with self._state_lock:
                    self._running = False

        threading.Thread(target=worker, name="netguard-scan", daemon=True).start()
        return True

    @contextmanager
    def maintenance(self):
        """Prevent monitor workers from writing while an administrator resets data.

        A worker already inside scan_once completes before the reset starts.
        Pending workers skip instead of repopulating deleted records.
        """
        with self._state_lock:
            if self._maintenance:
                raise RuntimeError("A data reset is already in progress.")
            self._maintenance = True
        try:
            with self._scan_lock:
                yield
                with self._state_lock:
                    self._last_scan_id = None
                    self._last_finished = None
                    self._last_success = None
                    self._last_error = None
        finally:
            with self._state_lock:
                self._maintenance = False

    def start_monitor(self, interval_seconds: int = 10) -> None:
        if self._monitor_thread is not None:
            return
        if interval_seconds < 10:
            raise ValueError("Monitoring interval must be at least 10 seconds.")
        self.monitor_enabled = True
        self.interval_seconds = interval_seconds

        def monitor_loop():
            while not self._stop.is_set():
                try:
                    if active_router(self.app):
                        self.start_scan(rapid=True)
                except Exception:
                    self.app.logger.exception("Automatic monitor could not start scan")
                self._stop.wait(interval_seconds)

        self._monitor_thread = threading.Thread(
            target=monitor_loop, name="netguard-monitor", daemon=True
        )
        self._monitor_thread.start()

    def stop_monitor(self):
        self._stop.set()
        self.monitor_enabled = False
