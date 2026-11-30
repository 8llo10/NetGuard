"""Seven working NetGuard screens + router settings and JSON scan status.

All state-changing requests use POST, require login (except login itself), and
are CSRF protected. HTTP endpoints never accept arbitrary scan targets.
"""
from __future__ import annotations

import sqlite3
import hashlib
import subprocess
import csv
import io
import ipaddress
from contextlib import closing
from datetime import datetime, timedelta, timezone

from flask import (
    abort, flash, g, jsonify, redirect, render_template,
    request, session, url_for,
)

from netguard.notifications import native_desktop_enabled, send_desktop
from netguard.inventory import approve_device, connect, inventory, normalize_mac, recent_security_events
from netguard.security_events import EVENT_LABELS
from netguard.profiles import (
    active_profile, add_profile, edit_profile, list_profiles,
    open_profiles, select_profile,
)
from .auth import (
    LoginLimiter, csrf_token, csrf_valid, login_required,
    current_admin, establish_session, revoke_session, verify_user, audit_action, recent_admin_audit,
)
from .services import active_router, device_database
from netguard.network import (
    active_ipv4_adapters, adapters_with_gateways, local_infrastructure_identities,
)
from netguard.diagnostics import assess_profile, with_runtime
from netguard.storage_health import storage_health
from netguard.local_maintenance import backup, prune
from netguard.data_reset import clear_current_network, clear_everything
from netguard.wifi_presence import connected_stations, station_events
from netguard.lab_acceptance import acceptance_report, acceptance_csv, record_check


def csv_cell(value):
    # Spreadsheet formula injection: user-controlled names and notes are text.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def csv_download(app, filename, headers, rows):
    def generate():
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        for row in (headers,):
            writer.writerow(row)
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)
        for row in rows:
            writer.writerow(csv_cell(value) for value in row)
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate(0)
    response = app.response_class(generate(), mimetype="text/csv")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


def _table_rows(con, sql: str, params=()) -> list[dict]:
    return [dict(row) for row in con.execute(sql, params)]


def _overview(app, *, include_history=True) -> dict:
    """Collect actual database facts only. Absence from ARP != Offline."""
    router = active_router(app)
    path = device_database(app, router)
    with closing(connect(str(path))) as con:
        # A single read snapshot keeps counters and device rows consistent.
        con.execute("BEGIN")
        devices = inventory(
            con, trust_policy=router.get("trust_policy", "OFF_ONLY") if router else "OFF_ONLY",
            router_association_enabled=bool(router and router.get("mode") == "openwrt_ssh"),
        )
        # Legacy records may predate self/gateway filtering. Exclude them
        # from all client-facing inventory counts without rewriting history.
        if router:
            infrastructure_ips, infrastructure_macs = local_infrastructure_identities(
                ipaddress.IPv4Network(router["network"]), gateway=router["gateway"],
            )
            devices = [
                device for device in devices
                if (device["last_ip"] or "") not in infrastructure_ips
                and device["mac"] not in infrastructure_macs
            ]
        last = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        alert_totals = con.execute(
            """SELECT COUNT(*) + (SELECT COUNT(*) FROM network_events) AS all_count,
                      COUNT(CASE WHEN event_type IN ('NEW_UNKNOWN_DEVICE','UNKNOWN_DEVICE_REMINDER') THEN 1 END)
                        AS new_unknown_count
               FROM alerts"""
        ).fetchone()
        event_revision_rows = []
        for table in ("alerts", "network_events"):
            event_revision_rows.extend(tuple(row) for row in con.execute(
                f"SELECT id,desktop_status,email_status,telegram_status FROM {table} ORDER BY id DESC LIMIT 150"
            ))
        event_revision = hashlib.sha256(repr(event_revision_rows).encode()).hexdigest()[:16]
        wifi_events_available = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='wifi_events'"
        ).fetchone() is not None
        latest_wifi_event_id = (
            con.execute("SELECT COALESCE(MAX(id), 0) FROM wifi_events").fetchone()[0]
            if wifi_events_available else 0
        )
        history = _table_rows(con, "SELECT * FROM scans ORDER BY id DESC LIMIT 60") if include_history else []
    return {
        "router": router, "devices": devices,
        "last_scan": dict(last) if last is not None else None,
        "alert_count": alert_totals["all_count"],
        "event_revision": event_revision,
        "unknown_alert_count": alert_totals["new_unknown_count"],
        "latest_wifi_event_id": latest_wifi_event_id,
        "history": history,
        "unknown_count": sum(d["trust_status"] == "UNKNOWN" for d in devices),
        "review_unknown_count": sum(d["trust_status"] == "UNKNOWN" and not d["archived_unknown"] for d in devices),
        "archived_unknown_count": sum(d["archived_unknown"] for d in devices),
        "recent_unknown_count": sum(d["trust_status"] == "UNKNOWN" and d["recently_seen"] for d in devices),
        "trusted_count": sum(d["trust_status"] == "TRUSTED" for d in devices),
        "router_confirmed_count": sum(d["confirmed_online"] for d in devices),
        "latest_seen_count": sum(d["observation_state"] == "OBSERVED_LATEST_SCAN" for d in devices),
        "recent_seen_count": sum(d["recently_seen"] for d in devices),
        "disconnected_count": sum(d["presence_status"] == "ROUTER_DISCONNECTED" for d in devices),
        "presence_revision": hashlib.sha256(repr(sorted((d["mac"], d["presence_status"], d["recently_seen"], d["confirmed_online"], d["trust_status"], d["name"], d["last_ip"], d["ip_is_recent"], d["owner"], d["detection_episodes"], d["observed_ap_joins"], d["observed_hotspot_rejoins"], d["archived_unknown"]) for d in devices)).encode()).hexdigest()[:16],
    }


def _activity(app, router: dict | None) -> list[dict]:
    """Aggregate the full seven-day UTC history, independent of page limits."""
    now = datetime.now(timezone.utc).date()
    counts = {}
    if router is not None:
        start = (now - timedelta(days=6)).isoformat()
        end = (now + timedelta(days=1)).isoformat()
        with closing(connect(str(device_database(app, router)))) as con:
            counts = dict(con.execute(
                """SELECT substr(scanned_at_utc, 1, 10), COUNT(*) FROM scans
                   WHERE scanned_at_utc >= ? AND scanned_at_utc < ?
                   GROUP BY substr(scanned_at_utc, 1, 10)""", (start, end),
            ).fetchall())
    days = []
    max_value = max(counts.values(), default=1)
    for offset in range(6, -1, -1):
        day = now - timedelta(days=offset)
        n = counts.get(day.isoformat(), 0)
        days.append({
            "label": day.strftime("%a"),
            "date": day.isoformat(),
            "count": n,
            "max": max(1, max_value),
        })
    return days


def register_routes(app):
    limiter = LoginLimiter()
    reset_limiter = LoginLimiter()

    @app.before_request
    def prepare_user_and_csrf():
        g.user = current_admin()
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            token = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
            if not csrf_valid(token):
                abort(400, "Your form session expired. Refresh the page and try again.")

    @app.context_processor
    def template_context():
        router = active_router(app)
        return {
            "csrf_token": csrf_token,
            "event_labels": EVENT_LABELS,
            "native_desktop": native_desktop_enabled(),
            "active_router": router,
            "scan_state": app.extensions["netguard_scan"].state_for_profile(router),
        }

    @app.errorhandler(400)
    def bad_request(error):
        # A rejected Host has no URL adapter; do not render url_for() or echo it.
        if request.url_rule is None and request.routing_exception is not None:
            return app.response_class('Invalid request.', status=400, mimetype='text/plain')
        return render_template("error.html", title="Invalid request", message=str(error.description)), 400

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", title="Page not found", message="The requested page does not exist."), 404

    @app.get("/login")
    def login_page():
        if g.user:
            return redirect(url_for("dashboard"))
        with closing(sqlite3.connect(str(app.config["AUTH_DB"]))) as con:
            setup_needed = con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        return render_template("login.html", setup_needed=setup_needed)

    @app.post("/login")
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        address = request.remote_addr or "local"
        if not limiter.reserve(address):
            flash("Too many attempts. Try again in five minutes.", "error")
            return redirect(url_for("login_page"))
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = verify_user(username, password)
        if user is None:
            audit_action("Unauthenticated", "LOGIN_FAILED")
            flash("Incorrect username or password.", "error")
            return redirect(url_for("login_page"))
        limiter.clear(address)
        establish_session(user["id"])
        audit_action(user["username"], "LOGIN")
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    @login_required
    def logout():
        audit_action(g.user["username"], "LOGOUT")
        revoke_session()
        return redirect(url_for("login_page"))

    @app.get("/")
    @app.get("/dashboard")
    @login_required
    def dashboard():
        state = _overview(app)
        state["activity"] = _activity(app, state["router"])
        state["recent_devices"] = sorted(
            [d for d in state["devices"] if d["recently_seen"]],
            key=lambda d: d["last_seen_utc"], reverse=True
        )[:7]
        with closing(connect(str(device_database(app, state["router"])))) as con:
            state["recent_alerts"] = recent_security_events(con, limit=4)
        device_names = {d["mac"]: d["name"] for d in state["devices"]}
        for event in state["recent_alerts"]:
            event["name"] = "Network event" if event["network_event"] else device_names.get(event["mac"], "Unknown device")
        state["recent_history"] = state["history"][:5]
        return render_template("dashboard.html", **state, active_page="dashboard", title="Overview")

    @app.get("/devices")
    @login_required
    def devices_page():
        state = _overview(app)
        scope = request.args.get("scope", "recent")
        if scope not in {"recent", "all", "connected", "disconnected", "archived"}:
            abort(400, "Unsupported device scope.")
        recent_devices = [d for d in state["devices"] if d["recently_seen"]]
        return render_template(
            "devices.html", **state, active_page="devices",
            title="Devices", records=(recent_devices if scope == "recent"
                                     else [d for d in state["devices"] if d["confirmed_online"]]
                                     if scope == "connected" else [d for d in state["devices"] if d["presence_status"] == "ROUTER_DISCONNECTED"]
                                     if scope == "disconnected" else [d for d in state["devices"] if d["archived_unknown"]]
                                      if scope == "archived" else state["devices"]),
            heading="Devices",
            description="Recently detected clients and saved device history.",
            view=scope,
        )

    @app.get("/unknown")
    @login_required
    def unknown_page():
        state = _overview(app)
        return render_template(
            "devices.html", **state, active_page="unknown", title="Unknown devices",
            records=[r for r in state["devices"] if r["trust_status"] == "UNKNOWN" and not r["archived_unknown"]],
            heading="Unknown devices",
            description="New or unapproved MAC addresses pending an administrator's review.",
            view="unknown",
        )

    @app.get("/trusted")
    @login_required
    def trusted_page():
        state = _overview(app)
        return render_template(
            "devices.html", **state, active_page="trusted", title="Trusted devices",
            records=[r for r in state["devices"] if r["trust_status"] == "TRUSTED"],
            heading="Trusted devices",
            description="Devices approved by an administrator. Approval is not cryptographic identity proof.",
            view="trusted",
        )

    def verify_form_network(router):
        # A stale tab must not apply a device decision to another selected LAN.
        submitted = request.form.get("profile_id")
        if submitted is not None and (not router or submitted != str(router["id"])):
            abort(400, "The selected network changed. Refresh the page before continuing.")

    @app.post("/devices/approve")
    @login_required
    def approve():
        mac = request.form.get("mac", "")
        name = request.form.get("name", "").strip() or None
        owner = request.form.get("owner", "").strip() or None
        router = active_router(app)
        verify_form_network(router)
        if not router:
            flash("Configure a network before approving devices.", "error")
            return redirect(url_for("unknown_page"))
        with closing(connect(str(device_database(app, router)))) as con:
            try:
                approve_device(
                    con, mac, name=name, owner=owner,
                    trust_policy=router.get("trust_policy", "OFF_ONLY"),
                    verification_mode=request.form.get("verification_mode"),
                    confirmed_mac=request.form.get("confirmed_mac") == "yes",
                    confirmed_reconnected=request.form.get("confirmed_reconnected") == "yes",
                    reviewed_by=g.user["username"],
                )
            except ValueError as exc:
                flash(str(exc), "error")
            else:
                audit_action(g.user["username"], "DEVICE_APPROVED", network_id=router["id"], target="MAC ending " + normalize_mac(mac)[-5:])
                flash("Device added to Trusted.", "success")
        return redirect(url_for("unknown_page"))

    @app.post("/devices/label")
    @login_required
    def label_device():
        """Edit a device label without modifying trust or fabricating evidence."""
        router = active_router(app)
        verify_form_network(router)
        if router is None:
            abort(400, "No active network.")
        try:
            mac = normalize_mac(request.form.get("mac", ""))
            name = request.form.get("name", "").strip()
            owner = request.form.get("owner", "").strip()
            if not (1 <= len(name) <= 100):
                raise ValueError("Device name must be 1–100 characters.")
            if len(owner) > 100:
                raise ValueError("Device owner name must be at most 100 characters.")
            with closing(connect(str(device_database(app, router)))) as con:
                with con:
                    updated = con.execute(
                        "UPDATE devices SET custom_name=?,owner=? WHERE mac=?",
                        (name, owner or None, mac),
                    ).rowcount
            if updated:
                audit_action(g.user["username"], "DEVICE_LABEL_UPDATED", network_id=router["id"], target="MAC ending " + mac[-5:])
            flash("Device label updated." if updated else "Device not found.",
                  "success" if updated else "error")
        except ValueError as exc:
            flash(str(exc), "error")

        view = request.form.get("return_view", "all")
        if view == "trusted":
            return redirect(url_for("trusted_page"))
        if view == "unknown":
            return redirect(url_for("unknown_page"))
        if view == "latest":
            return redirect(url_for("devices_page"))
        if view in {"recent", "connected", "disconnected", "archived"}:
            return redirect(url_for("devices_page", scope=view))
        return redirect(url_for("devices_page", scope="all"))

    @app.post("/devices/untrust")
    @login_required
    def untrust():
        router = active_router(app)
        verify_form_network(router)
        if not router:
            abort(400, "No active router profile.")
        try:
            mac = normalize_mac(request.form.get("mac", ""))
        except ValueError:
            abort(400, "Invalid MAC address.")
        with closing(connect(str(device_database(app, router)))) as con:
            with con:
                cur = con.execute(
                    """UPDATE devices SET trust_status='UNKNOWN',
                    verified_at_utc=NULL,verification_mode=NULL,verified_by=NULL
                    WHERE mac=? AND trust_status='TRUSTED'""", (mac,)
                )
                if cur.rowcount == 1:
                    scan = con.execute("SELECT MAX(id) FROM scans").fetchone()[0]
                    if scan is not None:
                        con.execute(
                            """INSERT INTO alerts(scan_id,mac,event_type,created_at_utc,details)
                            VALUES (?,?,'MANUALLY_UNTRUSTED',?,?)""",
                            (scan, mac, datetime.now(timezone.utc).isoformat(),
                             "Administrator revoked trust"),
                        )
            if cur.rowcount:
                audit_action(g.user["username"], "DEVICE_TRUST_REVOKED", network_id=router["id"], target="MAC ending " + mac[-5:])
            flash("Device moved to Unknown." if cur.rowcount else "Device not found.",
                  "success" if cur.rowcount else "error")
        return redirect(url_for("trusted_page"))

    @app.get("/alerts")
    @login_required
    def alerts_page():
        state = _overview(app)
        with closing(connect(str(device_database(app, state["router"])))) as con:
            items = recent_security_events(con, limit=150)
            labels = {d["mac"]: d["name"] for d in state["devices"]}
        current_trust = {d["mac"]: d["trust_status"] for d in state["devices"]}
        for item in items:
            item["name"] = "Network event" if item["network_event"] else labels.get(item["mac"], "Unknown")
            item["current_trust"] = current_trust.get(item["mac"], "UNKNOWN")
        return render_template(
            "partials/alerts_popup.html" if request.args.get("fragment") == "1" else "alerts.html", **state, active_page="alerts", title="Alerts", alerts=items,
            email_enabled=False, telegram_enabled=False, reminder_minutes=app.config['ALERT_REMINDER_SECONDS'] / 60
        )

    @app.post("/alerts/test-desktop")
    @login_required
    def test_desktop_notification():
        if not native_desktop_enabled():
            abort(400, "Windows notifications are unavailable.")
        now = datetime.now(timezone.utc).timestamp()
        if now - session.get("last_desktop_test", 0) < 20:
            flash("Please wait before testing again.", "warning")
        else:
            session["last_desktop_test"] = now
            try:
                send_desktop({"event_type": "TEST"})
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                flash("Windows notification request failed.", "error")
            else:
                flash("Notification submitted to Windows. Confirm that it appeared.", "success")
        return redirect(url_for("alerts_page", fragment=1) if request.form.get("popup") == "1" else url_for("alerts_page"))

    @app.post("/alerts/test-mobile")
    @login_required
    def test_mobile_notification():
        abort(404)  # External delivery is reserved for future work.

    @app.get("/history")
    @login_required
    def history_page():
        state = _overview(app)
        return render_template("history.html", **state, active_page="history", title="Scan history")

    def _wifi_view_state():
        state = _overview(app)
        router = state["router"]
        wifi = bool(router and router.get("mode") == "openwrt_ssh")
        devices = []
        events = []
        if wifi:
            with closing(connect(str(device_database(app, router)))) as con:
                devices = connected_stations(con)
                events = station_events(con, limit=60)
        scan = app.extensions["netguard_scan"].state_for_profile(router)
        # A recent success/error for another saved network cannot prove this
        # AP is currently reachable. Keep per-network historical rows stale.
        if not wifi or scan.get("router_status_profile_id") != int(router["id"]):
            scan["last_router_success_utc"] = None
            scan["router_station_count"] = None
            scan["router_error"] = None
            scan["router_event_stream_connected"] = False
        last = scan["last_router_success_utc"]
        fresh = False
        if last:
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds()
                fresh = 0 <= age < 40 and not scan["router_error"]
            except ValueError:
                pass
        return {
            "router": router, "wifi_supported": wifi,
            "stations": devices, "wifi_events": events,
            "wifi_fresh": fresh, "wifi_scan": scan,
        }

    @app.get("/wifi")
    @login_required
    def wifi_page():
        state = _wifi_view_state()
        return render_template(
            "wifi.html", **state, active_page="wifi", title="Live Wi-Fi",
        )

    @app.get("/api/wifi-fragment")
    @login_required
    def api_wifi_fragment():
        state = _wifi_view_state()
        return render_template("partials/wifi_live.html", **state)

    @app.get("/lab")
    @login_required
    def lab_page():
        state = _overview(app)
        report = None
        if state["router"]:
            with closing(connect(str(device_database(app, state["router"])))) as con:
                report = acceptance_report(con)
        adapters = active_ipv4_adapters()
        if not app.config["TESTING"]:
            adapters = adapters_with_gateways(adapters)
        preflight = assess_profile(state["router"], adapters)
        return render_template(
            "lab.html", **state, report=report, preflight=preflight,
            active_page="lab", title="Real network lab",
        )

    @app.post("/lab/check")
    @login_required
    def lab_record_check():
        router = active_router(app)
        if router is None:
            flash("Add an authorized network before recording a lab test.", "error")
            return redirect(url_for("settings_page"))
        try:
            with closing(connect(str(device_database(app, router)))) as con:
                record_check(
                    con, check_id=request.form.get("check_id", ""),
                    status=request.form.get("status", ""),
                    note=request.form.get("note", ""),
                    scan_id=request.form.get("scan_id", ""),
                    reviewer=g.user["username"],
                )
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            flash("Operator result recorded for this network.", "success")
        return redirect(url_for("lab_page"))

    @app.get("/lab/export.csv")
    @login_required
    def lab_export_csv():
        router = active_router(app)
        if router is None:
            abort(400, "Add a network before exporting lab evidence.")
        with closing(connect(str(device_database(app, router)))) as con:
            report = acceptance_report(con)
        response = app.response_class(
            acceptance_csv(report), mimetype="text/csv; charset=utf-8"
        )
        response.headers["Content-Disposition"] = (
            "attachment; filename=netguard-lab-operator-checklist.csv"
        )
        return response

    @app.get("/settings")
    @login_required
    def settings_page():
        adapters = active_ipv4_adapters()
        if not app.config["TESTING"]:
            adapters = adapters_with_gateways(adapters)
        with closing(open_profiles(str(app.config["PROFILES_DB"]))) as con:
            profiles = list_profiles(con)
        for profile in profiles:
            network = ipaddress.IPv4Network(profile["network"])
            profile["subnet_mask"] = str(network.netmask)
            matches = [
                adapter for adapter in adapters
                if ipaddress.IPv4Address(adapter["ip"]) in network
                and (not profile["interface"] or adapter["name"] == profile["interface"])
            ]
            profile["host_ip"] = matches[0]["ip"] if len(matches) == 1 else None
            profile["host_adapter"] = matches[0]["name"] if len(matches) == 1 else None
        active = next((item for item in profiles if item["active"]), None)
        readiness = with_runtime(assess_profile(active, adapters), app.extensions["netguard_scan"].state_for_profile(active))
        storage = None
        if active:
            try:
                path = device_database(app, active)
                with closing(connect(str(path))) as con:
                    storage = storage_health(con, path)
            except (OSError, sqlite3.Error):
                app.logger.exception("Storage health unavailable")
        return render_template(
            "settings.html", active_page="settings", title="Network settings",
            profiles=profiles, local_adapters=adapters, preflight=readiness, storage=storage,
            admin_audit=recent_admin_audit(),
        )

    @app.get("/api/network-preflight")
    @login_required
    def api_network_preflight():
        """Only local adapter facts; sends no packets to the gateway or clients."""
        adapters = active_ipv4_adapters()
        if not app.config["TESTING"]:
            adapters = adapters_with_gateways(adapters)
        router = active_router(app)
        return jsonify(with_runtime(assess_profile(router, adapters), app.extensions["netguard_scan"].state_for_profile(router)))

    @app.get("/export/scan-history.csv")
    @login_required
    def export_scan_history():
        """CSV of real persisted scans, no per-device identifiers.

        Authenticated, no external upload and no sample or fabricated results.
        """
        router = active_router(app)
        path = device_database(app, router)
        def rows():
            with closing(connect(str(path))) as con:
                yield from con.execute("""
                    SELECT s.id, s.scanned_at_utc, s.network, s.arp_sweeps,
                           s.arp_count, s.router_snapshot_count, s.observed_count,
                           (SELECT COUNT(*) FROM alerts a WHERE a.scan_id=s.id
                            AND a.event_type='NEW_UNKNOWN_DEVICE'), s.windows_count
                    FROM scans s ORDER BY s.id DESC
                """)
        return csv_download(app, "netguard-real-scan-history.csv",
            ["scan_id","scanned_at_utc","network_cidr","arp_sweeps","arp_responses",
             "router_records_including_mac_only","observed_identifiers","new_unknown_alerts",
             "windows_observations"], rows())

    @app.get("/export/devices.csv")
    @login_required
    def export_devices():
        state = _overview(app, include_history=False)
        columns = ("mac","name","last_ip","latest_observed_ip","ip_is_recent","trust_status",
                   "presence_status","first_seen_utc","last_seen_utc","last_evidence","manufacturer","owner","detection_episodes","observed_ap_joins","observed_hotspot_rejoins","archived_unknown")
        audit_action(g.user["username"], "DEVICE_REPORT_EXPORTED",
                     network_id=state["router"]["id"] if state["router"] else None)
        return csv_download(app, "netguard-device-inventory.csv", columns,
                            (tuple(d.get(k) for k in columns) for d in state["devices"]))

    @app.get("/export/security-events.csv")
    @login_required
    def export_security_events():
        router = active_router(app)
        path = device_database(app, router)
        def rows():
            with closing(connect(str(path))) as con:
                yield from con.execute("""
                    SELECT 'device',a.id,a.created_at_utc,a.event_type,s.network,a.mac,o.ip,
                           a.details,a.desktop_status,a.email_status,a.telegram_status
                    FROM alerts a JOIN scans s ON s.id=a.scan_id
                    LEFT JOIN observations o ON o.scan_id=a.scan_id AND o.mac=a.mac
                    UNION ALL
                    SELECT 'network',id,created_at_utc,event_type,network,mac,observed_ip,
                           details,desktop_status,email_status,telegram_status
                    FROM network_events ORDER BY 3 DESC,2 DESC
                """)
        audit_action(g.user["username"], "EVENT_REPORT_EXPORTED", network_id=router["id"] if router else None)
        return csv_download(app,"netguard-security-events.csv",
            ["event_scope","event_id","created_at_utc","event_type","network_cidr","mac","observed_ip",
             "details","desktop_delivery","email_delivery","mobile_delivery"],rows())

    @app.post("/settings/router")
    @login_required
    def router_setting():
        action = request.form.get("action", "")
        manager = app.extensions["netguard_scan"]
        try:
            with manager.maintenance():
                with closing(open_profiles(str(app.config["PROFILES_DB"]))) as con:
                    if action == "add":
                        if request.form.get("authorized") != "yes":
                            raise ValueError("Confirm that you are authorized to scan this network.")
                        add_profile(
                            con, name=request.form.get("name", ""),
                            vendor=request.form.get("vendor", "Unknown"),
                            model=request.form.get("model", ""),
                            gateway=request.form.get("gateway", ""),
                            network=request.form.get("network", ""),
                            mode=request.form.get("mode", "arp"),
                            snapshot_path=request.form.get("snapshot_path") or None,
                            interface=request.form.get("interface") or None,
                            ssid=request.form.get("ssid", ""),
                            trust_policy=request.form.get("trust_policy", "OFF_ONLY"),
                            ssh_user=request.form.get("ssh_user") or "root",
                            ssh_port=request.form.get("ssh_port") or 22,
                        )
                        flash("Network profile created. NetGuard can now scan this network.", "success")
                    elif action == "select":
                        select_profile(con, request.form.get("name", ""))
                        flash("Active network changed. Device inventories stay separate.", "success")
                    elif action == "edit":
                        edit_profile(
                            con, request.form.get("name", ""),
                            vendor=request.form.get("vendor"),
                            model=request.form.get("model"),
                            new_name=request.form.get("new_name"),
                            network=request.form.get("network"),
                            gateway=request.form.get("gateway"),
                            mode=request.form.get("mode"),
                            snapshot_path=request.form.get("snapshot_path") or None,
                            interface=request.form.get("interface") or "",
                            ssid=request.form.get("ssid", ""),
                            trust_policy=request.form.get("trust_policy", "OFF_ONLY"),
                            ssh_user=request.form.get("ssh_user") or "root",
                            ssh_port=request.form.get("ssh_port") or 22,
                        )
                        flash("Profile updated.", "success")
                    else:
                        abort(400, "Unsupported settings action.")
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash(f"Could not save router: {exc}", "error")
        else:
            audit_action(g.user["username"], "NETWORK_" + action.upper())
            # The 10-second monitor will keep running even with browser closed.
            # When a profile is added/selected/edited, begin its first scan now.
            if manager.monitor_enabled and not app.config["TESTING"]:
                manager.start_scan(rapid=True)
        return redirect(url_for("settings_page"))

    @app.post("/settings/maintenance")
    @login_required
    def maintain_inventory():
        action = request.form.get("action")
        if action not in ("backup", "prune"):
            abort(400)
        address = str(g.user["id"])
        if not reset_limiter.reserve(address):
            flash("Too many password attempts. Try again in five minutes.", "error")
            return redirect(url_for("settings_page"))
        if verify_user(g.user["username"], request.form.get("password", "")) is None:
            flash("Administrator password is incorrect.", "error")
            return redirect(url_for("settings_page"))
        reset_limiter.clear(address)
        try:
            with app.extensions["netguard_scan"].maintenance():
                router = active_router(app)
                if not router or request.form.get("profile_id") != str(router["id"]):
                    abort(400, "The selected network changed. Refresh the page before continuing.")
                path = device_database(app, router)
                if action == "backup":
                    saved = backup(path)
                    flash("Backup created: " + saved.name, "success")
                else:
                    if request.form.get("confirmation") != "ARCHIVE HISTORY":
                        abort(400)
                    saved, scans, observations = prune(path)
                    flash(f"Backup created: {saved.name}. Removed {scans} old scans and {observations} observations.", "success")
                audit_action(g.user["username"], "INVENTORY_" + action.upper(), network_id=router["id"])
        except (ValueError, OSError, sqlite3.Error, RuntimeError):
            app.logger.exception("Inventory maintenance failed")
            flash("Maintenance failed. Check local logs.", "error")
        return redirect(url_for("settings_page"))

    @app.post("/settings/reset")
    @login_required
    def reset_network_data():
        """Explicit, password-confirmed local reset, synchronized with scanner."""
        scope = request.form.get("scope", "")
        expected = "CLEAR NETWORK" if scope == "network" else "DELETE ALL"
        if scope not in ("network", "all"):
            abort(400, "Unsupported reset scope.")
        if request.form.get("confirmation", "") != expected:
            flash(f"Type {expected} exactly to confirm deletion.", "error")
            return redirect(url_for("settings_page"))
        password = request.form.get("password", "")
        address = str(g.user["id"])
        if not reset_limiter.reserve(address):
            flash("Too many password attempts. Try again in five minutes.", "error")
            return redirect(url_for("settings_page"))
        if not password or verify_user(g.user["username"], password) is None:
            audit_action(g.user["username"], "RESET_AUTH_FAILED")
            flash("Administrator password is incorrect. Nothing was erased.", "error")
            return redirect(url_for("settings_page"))
        reset_limiter.clear(address)
        manager = app.extensions["netguard_scan"]
        try:
            with manager.maintenance():
                if scope == "network":
                    router = active_router(app)
                    verify_form_network(router)
                    if not router:
                        raise ValueError("No active network to clear.")
                    result = clear_current_network(app.config["DATA_DIR"], router)
                else:
                    result = clear_everything(
                        app.config["DATA_DIR"], app.config["PROFILES_DB"]
                    )
        except (ValueError, OSError, sqlite3.Error, RuntimeError) as exc:
            app.logger.warning("Network reset was not completed: %s", exc)
            flash("Could not complete the reset. Check the local application log.", "error")
        else:
            audit_action(g.user["username"], "NETWORK_DATA_RESET" if scope == "network" else "ALL_NETWORK_DATA_RESET", network_id=router["id"] if scope == "network" else None)
            if scope == "network":
                flash(
                    f"Cleared {result['devices']} devices, {result['scans']} scans "
                    f"and {result['alerts']} alerts from the selected network. "
                    "Its settings remain saved; automatic scans can discover devices again.",
                    "success",
                )
            else:
                flash(
                    f"Removed {result['networks']} network profiles and erased all "
                    "local device, scan, alert and lab records. "
                    "Admin login and administrative audit are retained. Monitoring waits for a new network.",
                    "success",
                )
        return redirect(url_for("settings_page"))

    @app.post("/scan")
    @login_required
    def scan_action():
        wants_json = request.accept_mimetypes.best == "application/json"
        if not active_router(app):
            if wants_json:
                return jsonify({"started": False, "error": "Configure a network first."}), 400
            flash("Configure a router/network in Settings first.", "error")
            return redirect(url_for("settings_page"))
        started = app.extensions["netguard_scan"].start_scan()
        if wants_json:
            return jsonify({"started": started, "error": None})
        flash("Live scan started." if started else "A scan is already running.",
              "success" if started else "info")
        return redirect(url_for("dashboard"))

    @app.get("/api/recent-events")
    @login_required
    def api_recent_events():
        state = _overview(app)
        with closing(connect(str(device_database(app, state["router"])))) as con:
            items = recent_security_events(con, limit=4)
        names = {d["mac"]: d["name"] for d in state["devices"]}
        trust = {d["mac"]: d["trust_status"] for d in state["devices"]}
        for item in items:
            item["name"] = "Network event" if item["network_event"] else names.get(item["mac"], "Unknown device")
            item["currently_trusted"] = trust.get(item["mac"]) == "TRUSTED"
        return render_template("partials/recent_events.html", recent_alerts=items)

    @app.get("/api/recent-scans")
    @login_required
    def api_recent_scans():
        """Return a fragment containing only real, saved scans for the dashboard."""
        state = _overview(app)
        return render_template(
            "partials/recent_scans.html",
            recent_history=state["history"][:5],
        )

    @app.get("/api/scan-activity")
    @login_required
    def api_scan_activity():
        """Seven days of real saved scans, never fabricated live traffic."""
        state = _overview(app)
        return jsonify({
            "days": _activity(app, state["router"]),
            "profile_id": state["router"]["id"] if state["router"] else None,
        })

    @app.get("/api/device-rows")
    @login_required
    def api_device_rows():
        """Server-rendered row fragment, only on new completed scans.

        Browser requests status each second, but never overwrites an open
        approval form or active search. This endpoint returns database rows
        with Jinja escaping and CSRF-protected action forms.
        """
        view = request.args.get("view", "all")
        if view not in {"all", "recent", "connected", "disconnected", "unknown", "trusted", "archived", "preview"}:
            abort(400, "Unsupported device view.")
        state = _overview(app, include_history=False)
        rows = state["devices"]
        if view == "recent":
            rows = [d for d in rows if d["recently_seen"]]
        elif view == "connected":
            rows = [d for d in rows if d["confirmed_online"]]
        elif view == "disconnected":
            rows = [d for d in rows if d["presence_status"] == "ROUTER_DISCONNECTED"]
        elif view == "unknown":
            rows = [d for d in rows if d["trust_status"] == "UNKNOWN" and not d["archived_unknown"]]
        elif view == "archived":
            rows = [d for d in rows if d["archived_unknown"]]
        elif view == "trusted":
            rows = [d for d in rows if d["trust_status"] == "TRUSTED"]
        if view == "preview":
            rows = sorted(
                (d for d in rows if d["recently_seen"]),
                key=lambda d: d["last_seen_utc"], reverse=True,
            )[:7]
        return render_template(
            "partials/device_rows.html", records=rows,
            preview=view == "preview", router=state["router"], view=view,
        )

    @app.get("/api/status")
    @login_required
    def api_status():
        state = _overview(app, include_history=False)
        scan_state = app.extensions["netguard_scan"].state_for_profile(state["router"])
        return jsonify({
            "scan": scan_state,
            "profile_id": state["router"]["id"] if state["router"] else None,
            "monitor_configured": state["router"] is not None,
            "monitor_running": bool(state["router"] and scan_state["monitor_enabled"]),
            "router_mode": state["router"]["mode"] if state["router"] else None,
            "last_scan": state["last_scan"],
            "observed_count": state["recent_seen_count"],
            "inventory_count": len(state["devices"]),
            "unknown_count": state["unknown_count"],
            "recent_unknown_count": state["recent_unknown_count"],
            "review_unknown_count": state["review_unknown_count"],
            "archived_unknown_count": state["archived_unknown_count"],
            "trusted_count": state["trusted_count"],
            "router_confirmed_count": state["router_confirmed_count"],
            "disconnected_count": state["disconnected_count"],
            "presence_revision": state["presence_revision"],
            "event_revision": state["event_revision"],
            "alert_count": state["alert_count"],
            "unknown_alert_count": state["unknown_alert_count"],
            "latest_wifi_event_id": state["latest_wifi_event_id"],
            "latest_scan_time": state["last_scan"]["scanned_at_utc"] if state["last_scan"] else None,
            "network": state["router"]["network"] if state["router"] else None,
            "coverage": ("OPENWRT_AP_HOSTAPD_PLUS_PARTIAL_ARP"
                         if state["router"] and state["router"]["mode"] == "openwrt_ssh"
                         else "PARTIAL_ARP_OR_IMPORTED_SNAPSHOT"),
        })
