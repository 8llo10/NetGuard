"""Authorized LAN scanning and state, independent from Flask request lifecycle."""
from __future__ import annotations

import threading
import subprocess
import psutil
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.arp_scan import discover, enrich_devices, validate_network, vendor_for_mac
from netguard.inventory import connect, ingest_scan
from netguard.network_identity import verify_identity
from netguard.security_events import state as security_state
from netguard.security_events import monitor_health
from netguard.diagnostics import failure_diagnostic
from netguard.profiles import active_profile, open_profiles
from netguard.router_snapshot import load_router_snapshot
from netguard.network import (
    scan_adapter, scapy_interface, local_infrastructure_identities,
)
from netguard.discovery_policy import DiscoveryPlan, ClientScope
from netguard.windows_discovery import read_windows_evidence
from netguard.notifications import dispatch_one, native_desktop_enabled
from netguard.openwrt import read_associated_clients, event_stream_command, parse_hostapd_event
from netguard.wifi_presence import record_snapshot, record_hostapd_event


def active_router(app) -> dict | None:
    with closing(open_profiles(str(Path(app.config["PROFILES_DB"])))) as con:
        return active_profile(con)


_USE_ACTIVE_PROFILE = object()


def device_database(app, router=_USE_ACTIVE_PROFILE) -> Path:
    # Explicit None represents no selected network at the caller's snapshot.
    # Only a truly omitted argument may resolve the active profile again.
    if router is _USE_ACTIVE_PROFILE:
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
        self._notification_lock = threading.Lock()
        self._maintenance = False
        self._configuration_generation = 0
        self._last_attempt: str | None = None
        self._last_success: str | None = None
        self._scan_status_profile_id: int | None = None
        self._repeated_error_count = 0
        self._router_baselines: set[int] = set()
        self._last_router_success: str | None = None
        self._router_status_profile_id: int | None = None
        self._router_station_count: int | None = None
        self._router_error: str | None = None
        self._event_thread: threading.Thread | None = None
        self._event_proc: subprocess.Popen | None = None
        self._event_signature: tuple | None = None
        self._event_stream_connected = False
        self._running = False
        self._scan_phase = "idle"
        self._last_error: str | None = None
        self._diagnostic = None
        self._discovery_sources = None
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
                "scan_phase": self._scan_phase,
                "last_error": self._last_error,
                "diagnostic": self._diagnostic,
                "discovery_sources": self._discovery_sources,
                "scan_status_profile_id": self._scan_status_profile_id,
                "last_finished_utc": self._last_finished,
                "last_scan_id": self._last_scan_id,
                "last_attempt_utc": self._last_attempt,
                "last_success_utc": self._last_success,
                "reset_in_progress": self._maintenance,
                "last_router_success_utc": self._last_router_success,
                "router_status_profile_id": self._router_status_profile_id,
                "router_station_count": self._router_station_count,
                "router_error": self._router_error,
                "router_event_stream_connected": self._event_stream_connected,
                "monitor_enabled": self.monitor_enabled,
                "monitor_interval_seconds": self.interval_seconds,
            }

    def state_for_profile(self, router: dict | None) -> dict[str, Any]:
        """Expose only status evidence attributable to the selected network.

        Different saved profiles have separate SQLite inventories and must not
        inherit a previous network's successful scan or failure indicator.
        """
        state = self.state()
        selected = int(router["id"]) if router is not None else None
        if selected != state["scan_status_profile_id"]:
            state["running"] = False
            state["scan_phase"] = "idle"
            for key in ("last_error", "last_finished_utc", "last_scan_id",
                        "last_attempt_utc", "last_success_utc", "diagnostic", "discovery_sources"):
                state[key] = None
        if selected != state["router_status_profile_id"]:
            state["last_router_success_utc"] = None
            state["router_station_count"] = None
            state["router_error"] = None
            state["router_event_stream_connected"] = False
        if state["diagnostic"]:
            state["last_error"] = state["diagnostic"]["title"] + ". " + state["diagnostic"]["action"]
        return state

    def _set_scan_phase(self, profile_id: int, phase: str) -> None:
        """Expose genuine scan stages, never simulated completion percentages."""
        with self._state_lock:
            if self._running and self._scan_status_profile_id == profile_id:
                self._scan_phase = phase

    def scan_once(self, *, rapid: bool = False) -> dict[str, Any]:
        """A single explicit scan. Tests mock the ARP adapter; no fake results."""
        router = active_router(self.app)
        if not router:
            raise ValueError("Add a router/network profile in Settings before scanning.")
        subnet = validate_network(router["network"])
        if str(subnet) != router["network"]:
            raise ValueError("Invalid configured subnet.")
        self._set_scan_phase(int(router["id"]), "adapter")
        # Verify the host's ACTUAL active adapter before touching any external
        # router or client source. A saved, disconnected hotspot profile must
        # never trigger OpenWrt SSH or a scan of an unrelated CIDR.
        adapter = scan_adapter(subnet, router.get("interface") or None)
        # This computer (especially Windows Hotspot host) and the configured
        # gateway are network infrastructure, not devices connected to it.
        ignored_ips, ignored_macs = local_infrastructure_identities(
            subnet, gateway=router["gateway"], adapter_ip=adapter["ip"],
        )
        router_stations = None
        sources = {}
        def outcome(key, status, detail):
            sources[key] = {"status": status, "detail": detail}
        if router["mode"] != "arp":
            self._set_scan_phase(int(router["id"]), "router")
        if router["mode"] == "snapshot":
            path = router["snapshot_path"]
            if not path:
                raise ValueError("Router snapshot path is not configured.")
            # A snapshot is imported evidence, never an automatic live API.
            try:
                router_clients = load_router_snapshot(path, str(subnet), allowed_root="results")
                outcome("router", "passed", "Imported report loaded; this is not a live router connection.")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                self.app.logger.warning('Imported router report unavailable; continuing with live discovery: %s', exc)
                router_clients = []
                outcome('router', 'not_tested', 'Imported report unavailable or expired; live discovery continues.')
        elif router["mode"] == "openwrt_ssh":
            # These are actual hostapd associated Wi-Fi stations. A client
            # may have no IP yet; never invent one to fit the ARP inventory.
            try:
                router_stations = read_associated_clients(router)
            except (OSError, RuntimeError, ValueError) as exc:
                outcome("router", "failed", "Router client list unavailable. Local discovery continues.")
                self.app.logger.warning("Router source unavailable: %s", exc)
                with self._state_lock:
                    self._router_status_profile_id = int(router["id"])
                    self._router_error = "Router client list unavailable"
            else:
                outcome("router", "passed", "Live access point client list received.")
            # Include verified AP MAC associations even before DHCP/neighbor
            # resolution; the inventory stores unknown IP as NULL, never fake.
            router_clients = [
                {"ip": item["ip"], "mac": item["mac"]}
                for item in router_stations or []
            ]
        else:
            router_clients = []

        plan = DiscoveryPlan.for_cycle(
            rapid=rapid, passes=int(self.app.config["SCAN_PASSES"]),
            timeout=float(self.app.config["SCAN_TIMEOUT"]),
        )
        passes, timeout = plan.passes, plan.timeout
        self._set_scan_phase(int(router["id"]), "discovery")
        windows_clients = read_windows_evidence(adapter, subnet, router["gateway"])
        hotspot_complete = getattr(windows_clients, 'hotspot_complete', False)
        if hotspot_complete:
            outcome("windows", "passed", "Complete hotspot client report received.")
        elif windows_clients:
            outcome("windows", "passed", "Windows supplied recent device evidence; complete hotspot association is not verified.")
        else:
            outcome("windows", "not_tested", "No Windows discovery evidence available; this does not prove the network is empty.")
        if router_stations is not None or windows_clients or hotspot_complete:
            # hostapd can list an associated phone even if Npcap/ARP fails.
            # Do not misreport this as an SSH or router failure.
            try:
                selected_iface = scapy_interface(adapter)
                found = discover(subnet, selected_iface, timeout, passes)
                arp_devices = enrich_devices(found, labels={})
                outcome("arp", "passed", "Discovery completed. A missing reply does not prove disconnection.")
            except (OSError, RuntimeError, ValueError) as exc:
                self.app.logger.warning("ARP unavailable; keeping independent network observations: %s", exc)
                arp_devices = []
                issue = failure_diagnostic("discovery", exc)
                outcome("arp", "failed", issue["title"] + ". " + issue["action"])
        else:
            selected_iface = scapy_interface(adapter)
            found = discover(subnet, selected_iface, timeout, passes)
            arp_devices = enrich_devices(found, labels={})
            outcome("arp", "passed", "Discovery completed. A missing reply does not prove disconnection.")
        # Filter before ingest_scan so a local host/gateway can neither
        # inflate client counts nor generate a misleading new-device alert.
        gateway_macs = {item['mac'] for item in arp_devices if item['ip'] == router['gateway']}
        gateway_observation = (router['gateway'], next(iter(gateway_macs))) if len(gateway_macs) == 1 and router['gateway'] != adapter['ip'] else None
        if router["gateway"] == adapter["ip"]:
            outcome("gateway", "passed", "This computer is the configured gateway; no remote gateway test applies.")
        elif gateway_observation:
            outcome("gateway", "passed", "A gateway ARP reply was observed during this cycle.")
        else:
            outcome("gateway", "not_tested", "No unique gateway reply was observed; reachability is unverified.")
        # Refresh Windows evidence after active ARP; the OS neighbor cache may now contain additional reachable peers.
        if not self.app.config["TESTING"] and not hotspot_complete:
            refreshed = read_windows_evidence(adapter, subnet, router["gateway"])
            if getattr(refreshed, "hotspot_complete", False):
                windows_clients = refreshed
                hotspot_complete = True
                outcome("windows", "passed", "Complete hotspot client report received.")
            elif refreshed:
                by_key = {(x["mac"], x["ip"], x["evidence"]): x for x in [*windows_clients, *refreshed]}
                windows_clients = list(by_key.values())
                outcome("windows", "passed", "Reachable Windows neighbors collected before and after active discovery.")
        scope = ClientScope(ignored_ips, ignored_macs)
        arp_devices = scope.filter(arp_devices)
        router_clients = scope.filter(router_clients)
        windows_clients = scope.filter(windows_clients)
        arp_macs = {item["mac"] for item in arp_devices}
        extra = [item for item in windows_clients if item["ip"] and item["mac"] not in arp_macs]
        metadata = {(item["mac"], item["ip"]): item for item in enrich_devices(extra, labels={})} if extra else {}
        for item in windows_clients:
            info = metadata.get((item["mac"], item["ip"]), {})
            item["manufacturer"] = info.get("manufacturer") or vendor_for_mac(item["mac"])
            item["device_type"] = info.get("device_type")
            item["detected_name"] = info.get("device_name")
            item["detected_name_source"] = info.get("name_source")
        self._set_scan_phase(int(router["id"]), "saving")
        with closing(connect(str(device_database(self.app, router)))) as con:
            candidates = gateway_macs
            if router["gateway"] == adapter["ip"]:
                candidates = {str(a.address).replace("-",":").lower() for a in psutil.net_if_addrs().get(adapter["name"],[]) if a.family == psutil.AF_LINK}
            verify_identity(con, router["gateway"], candidates, require_evidence=not self.app.config["TESTING"])
            scan_id, observed = ingest_scan(
                con, str(subnet), arp_devices, router_clients,
                passes=passes if sources["arp"]["status"] == "passed" else 0, windows=windows_clients,
                email_enabled=False, telegram_enabled=False, desktop_enabled=native_desktop_enabled() and not self.app.config['TESTING'],
                reminder_seconds=self.app.config.get('ALERT_REMINDER_SECONDS', 86400),
                gateway_observation=gateway_observation, hotspot_complete=hotspot_complete,
            )
            with con:
                monitor_health(con, str(subnet), success=True, desktop=native_desktop_enabled() and not self.app.config['TESTING'], email=False, telegram=False)
            new_alerts = con.execute(
                "SELECT COUNT(*) FROM alerts WHERE scan_id=?", (scan_id,)
            ).fetchone()[0]
            if router_stations is not None:
                baseline = int(router["id"]) not in self._router_baselines
                station_stats = record_snapshot(
                    con, router_stations, baseline=baseline, subnet=str(subnet)
                )
                self._router_baselines.add(int(router["id"]))
                with self._state_lock:
                    self._router_status_profile_id = int(router["id"])
                    self._last_router_success = utc_stamp()
                    self._router_station_count = station_stats["associated_count"]
                    self._router_error = None
        sources["at_utc"] = utc_stamp()
        with self._state_lock:
            self._discovery_sources = sources
        return {
            "scan_id": scan_id, "arp_count": len(arp_devices),
            "router_snapshot_count": len(router_clients),
            "windows_count": len({item["mac"] for item in windows_clients}),
            "observed_count": len(observed),
            "new_alerts": new_alerts, "at_utc": utc_stamp(),
        }

    def start_scan(self, *, rapid: bool = False) -> bool:
        # Capture which saved profile this scan request belongs to. The
        # monitoring UI must never reuse a different profile's scan status.
        router_for_attempt = active_router(self.app)
        attempt_profile_id = int(router_for_attempt["id"]) if router_for_attempt else None
        with self._state_lock:
            if self._running or self._maintenance:
                return False
            if self._scan_status_profile_id != attempt_profile_id:
                self._last_error = None
                self._diagnostic = None
                self._discovery_sources = None
                self._last_success = None
                self._last_finished = None
                self._last_scan_id = None
                self._repeated_error_count = 0
            generation = self._configuration_generation
            self._scan_status_profile_id = attempt_profile_id
            self._running = True
            self._scan_phase = "adapter"
            self._last_attempt = utc_stamp()
            # Keep a failed readiness reason visible during retries, instead
            # of clearing/reappearing every ten seconds.

        def worker():
            try:
                # Hold an exclusive lock during the entire scan/write. A reset
                # cannot race with a live database insert.
                with self._scan_lock:
                    with self._state_lock:
                        if self._maintenance or generation != self._configuration_generation:
                            return
                    if active_router(self.app) != router_for_attempt:
                        return
                    result = self.scan_once(rapid=rapid)
                    with self._state_lock:
                        self._last_scan_id = result["scan_id"]
                        self._last_finished = result["at_utc"]
                        self._last_success = result["at_utc"]
                        self._last_error = None
                        self._diagnostic = None
                        self._scan_phase = "complete"
                        self._repeated_error_count = 0
            except Exception as exc:
                failed_phase = self._scan_phase
                error_message = f"{type(exc).__name__}: {exc}"
                with self._state_lock:
                    repeated = error_message == self._last_error
                    self._repeated_error_count = (
                        self._repeated_error_count + 1 if repeated else 1
                    )
                    should_log = self._repeated_error_count == 1 or (
                        self._repeated_error_count % 30 == 0
                    )
                    self._last_error = error_message
                    self._diagnostic = failure_diagnostic(failed_phase, exc)
                    self._scan_phase = "error"
                    self._last_finished = utc_stamp()
                    if router_for_attempt and router_for_attempt["mode"] == "openwrt_ssh":
                        self._router_status_profile_id = attempt_profile_id
                        self._router_error = "OpenWrt connection or AP snapshot failed"
                        self._last_router_success = None
                        self._router_station_count = None
                if router_for_attempt:
                    try:
                        with self._scan_lock:
                            if generation == self._configuration_generation and not self._maintenance and active_router(self.app) == router_for_attempt:
                                with closing(connect(str(device_database(self.app, router_for_attempt)))) as con, con:
                                    monitor_health(con, router_for_attempt['network'], success=False,
                                                   adapter_error=isinstance(exc, ValueError) and failed_phase == 'adapter',
                                                   desktop=native_desktop_enabled() and not self.app.config['TESTING'], email=False, telegram=False)
                    except Exception:
                        self.app.logger.exception('Could not persist monitoring health')
                if should_log:
                    if isinstance(exc, ValueError):
                        self.app.logger.warning(
                            "Network scan blocked by connection or configuration: %s. "
                            "Monitoring will retry; check Networks → Readiness.", exc
                        )
                    else:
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
            self._configuration_generation += 1
        try:
            with self._scan_lock, self._notification_lock:
                yield
                with self._state_lock:
                    self._last_scan_id = None
                    self._last_finished = None
                    self._last_success = None
                    self._last_error = None
                    self._diagnostic = None
                    self._discovery_sources = None
                    self._scan_status_profile_id = None
                    self._repeated_error_count = 0
                    self._router_baselines.clear()
                    self._router_status_profile_id = None
                    self._last_router_success = None
                    self._router_station_count = None
                    self._router_error = None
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
                    router = active_router(self.app)
                    self._sync_router_event_listener(router)
                    if router:
                        self.start_scan(rapid=True)
                except Exception:
                    self.app.logger.exception("Automatic monitor could not start scan")
                self._stop.wait(interval_seconds)

        self._monitor_thread = threading.Thread(
            target=monitor_loop, name="netguard-monitor", daemon=True
        )
        self._monitor_thread.start()

        def deliver_notifications():
            while not self._stop.wait(3):
                if not native_desktop_enabled():
                    continue
                try:
                    # Delivery must not block device discovery. Maintenance takes both locks.
                    if not self._notification_lock.acquire(blocking=False):
                        continue
                    try:
                        router = active_router(self.app)
                        if router and not self._maintenance:
                            with closing(connect(str(device_database(self.app, router)))) as con:
                                if native_desktop_enabled():
                                    if not dispatch_one(con, channel='desktop', profile_name=router['name'], network_event=True):
                                        dispatch_one(con, channel='desktop', profile_name=router['name'])
                    finally:
                        self._notification_lock.release()
                except Exception:
                    self.app.logger.exception('Notification worker failed')
        threading.Thread(target=deliver_notifications, name='netguard-notifications', daemon=True).start()

    @staticmethod
    def _signature(router):
        if not router or router.get("mode") != "openwrt_ssh":
            return None
        return (
            router["id"], router["gateway"], router.get("ssh_user"),
            router.get("ssh_port"), router.get("network"), router.get("interface")
        )

    def _sync_router_event_listener(self, router):
        signature = self._signature(router)
        if signature == self._event_signature and self._event_thread and self._event_thread.is_alive():
            return
        if self._event_proc and self._event_proc.poll() is None:
            self._event_proc.terminate()
        self._event_signature = signature
        with self._state_lock:
            self._event_stream_connected = False
        if signature is None or self._stop.is_set():
            return
        self._event_thread = threading.Thread(
            target=self._listen_hostapd, args=(dict(router), signature),
            name="netguard-openwrt-events", daemon=True,
        )
        self._event_thread.start()

    def _listen_hostapd(self, router, signature):
        proc = None
        try:
            # Never start an unverified SSH connection outside the actual
            # authorized LAN. Event stream is not a substitute for MAC checks.
            from netguard.openwrt import validate_openwrt_profile
            validate_openwrt_profile(router)
            scan_adapter(validate_network(router["network"]), router.get("interface") or None)
            proc = subprocess.Popen(
                event_stream_command(router), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
            )
            self._event_proc = proc
            # A running SSH process is not automatically proof of events:
            # only parsed hostapd messages are labelled event-sourced.
            with self._state_lock:
                self._event_stream_connected = proc.poll() is None
            assert proc.stdout is not None
            for line in proc.stdout:
                if self._stop.is_set() or self._event_signature != signature:
                    break
                event = parse_hostapd_event(line)
                if event is None:
                    continue
                with self._scan_lock:
                    with self._state_lock:
                        if self._maintenance:
                            continue
                    active = active_router(self.app)
                    if self._signature(active) != signature:
                        break
                    with closing(connect(str(device_database(self.app, active)))) as con:
                        # Do not accept asynchronous events before a verified scan.
                        if not self.app.config["TESTING"]:
                            with self._state_lock:
                                verified = self._scan_status_profile_id == active["id"] and self._last_success and not self._last_error
                            if not verified or not security_state(con, "identity-gateway-mac"):
                                continue
                        record_hostapd_event(con, event)
        except (OSError, ValueError, ConnectionError):
            self.app.logger.warning("OpenWrt event stream unavailable; association snapshots remain separate")
        finally:
            with self._state_lock:
                self._event_stream_connected = False
            if proc:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if self._event_proc is proc:
                self._event_proc = None

    def stop_monitor(self):
        self._stop.set()
        if self._event_proc and self._event_proc.poll() is None:
            self._event_proc.terminate()
        self.monitor_enabled = False
