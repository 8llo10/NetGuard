"""Web integration tests: no live LAN traffic, real Flask templates and SQLite."""
import tempfile
from contextlib import closing
import unittest
from pathlib import Path
from unittest.mock import patch

from netguard.inventory import connect, inventory, recent_alerts
from netguard.web import create_app
from netguard.web.auth import create_admin
from netguard.web.services import device_database


class WebIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app({
            "TESTING": True,
            "DATA_DIR": Path(self.temp.name),
            "SECRET_KEY": "only-for-tests-not-a-real-production-secret-12345",
        })
        create_admin(self.app.config["AUTH_DB"], "qaadmin", "UniqueLongTestPassword!24")
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def csrf(self):
        with self.client.session_transaction() as sess:
            return sess.get("_csrf")

    def login(self):
        page = self.client.get("/login")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Welcome back", page.data)
        return self.client.post("/login", data={
            "username": "qaadmin",
            "password": "UniqueLongTestPassword!24",
            "_csrf": self.csrf(),
        }, follow_redirects=True)

    def make_profile(self, name="Test Network", network="192.168.68.0/24", gateway="192.168.68.1"):
        response = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "add", "name": name,
            "vendor": "Lab", "model": "MVP", "gateway": gateway,
            "network": network, "mode": "arp", "authorized": "yes",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        return response

    def test_full_reports_are_authenticated_and_formula_safe(self):
        import csv
        import io
        from netguard.inventory import ingest_scan
        for endpoint in ("/export/devices.csv", "/export/security-events.csv", "/export/scan-history.csv"):
            self.assertEqual(self.client.get(endpoint).status_code, 302)
        self.login()
        self.make_profile()
        mac = "02:00:00:00:00:82"
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{"mac":mac,"ip":"192.168.68.82"}])
            with con:
                con.execute("UPDATE devices SET custom_name=? WHERE mac=?", ("=1+1",mac))
        devices = self.client.get("/export/devices.csv")
        rows = list(csv.DictReader(io.StringIO(devices.get_data(as_text=True))))
        self.assertEqual(rows[0]["name"], "'=1+1")
        self.assertEqual(rows[0]["mac"], mac)
        events = self.client.get("/export/security-events.csv")
        rows = list(csv.DictReader(io.StringIO(events.get_data(as_text=True))))
        self.assertEqual(rows[0]["event_type"], "NEW_UNKNOWN_DEVICE")
        self.assertIn("desktop_delivery", rows[0])
        self.assertNotIn("mobile_delivery", rows[0])
        self.assertNotIn("email_delivery", rows[0])

    def test_live_revision_tracks_delivery_and_label_changes(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        from netguard.web.services import active_router
        router = active_router(self.app)
        mac = "02:00:00:00:00:81"
        with closing(connect(str(device_database(self.app, router)))) as con:
            ingest_scan(con, router["network"], [{"mac":mac,"ip":"192.168.68.81"}], desktop_enabled=True)
        before = self.client.get("/api/status").json
        with closing(connect(str(device_database(self.app, router)))) as con, con:
            con.execute("UPDATE alerts SET desktop_status='SENT'")
            con.execute("UPDATE devices SET custom_name=? WHERE mac=?", ("Renamed device", mac))
        after = self.client.get("/api/status").json
        self.assertEqual(before["last_scan"]["id"], after["last_scan"]["id"])
        self.assertNotEqual(before["event_revision"], after["event_revision"])
        self.assertNotEqual(before["presence_revision"], after["presence_revision"])

    def test_login_requires_real_account(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])
        self.assertEqual(self.login().status_code, 200)

    def test_authentication_protects_api(self):
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 302)

    def test_csrf_missing_or_wrong_is_rejected(self):
        self.client.get("/login")
        self.assertEqual(self.client.post("/login", data={
            "username": "qaadmin", "password": "UniqueLongTestPassword!24",
        }).status_code, 400)
        self.assertEqual(self.client.post("/login", data={
            "username": "qaadmin", "password": "UniqueLongTestPassword!24", "_csrf": "fake",
        }).status_code, 400)

    def test_wrong_password_does_not_authenticate(self):
        self.client.get("/login")
        r = self.client.post("/login", data={
            "username": "qaadmin", "password": "wrong",
            "_csrf": self.csrf(),
        }, follow_redirects=True)
        self.assertIn(b"Incorrect username", r.data)
        self.assertEqual(self.client.get("/").status_code, 302)

    def test_all_seven_pages_render_from_real_db(self):
        self.login()
        for path, marker in [
            ("/dashboard", b"Network monitoring"),
            ("/devices", b"Recently detected"),
            ("/unknown", b"Unknown devices"),
            ("/trusted", b"Trusted devices"),
            ("/alerts", b"Network activity"),
            ("/history", b"Scan history"),
            ("/settings", b"Connect your network"),
        ]:
            with self.subTest(path=path):
                r = self.client.get(path)
                self.assertEqual(r.status_code, 200)
                self.assertIn(marker, r.data)

    def test_static_assets_are_available(self):
        self.login()
        for path in ("/static/css/app.css", "/static/css/clean.css", "/static/js/app.js", "/static/img/icons.svg"):
            with self.client.get(path) as response:
                self.assertEqual(response.status_code, 200)

    def test_user_can_save_router_profile_and_read_status(self):
        self.login()
        self.make_profile()
        r = self.client.get("/api/status")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json["inventory_count"], 0)
        self.assertEqual(r.json["coverage"], "PARTIAL_ARP_OR_IMPORTED_SNAPSHOT")
        self.assertIn(b"Test Network", self.client.get("/settings").data)

    def test_updated_command_center_and_device_tabs(self):
        self.login()
        self.make_profile()
        dashboard = self.client.get("/dashboard")
        self.assertIn(b"NETWORK OPERATIONS", dashboard.data)
        self.assertIn(b"Recent devices", dashboard.data)
        self.assertIn(b"Recent alerts", dashboard.data)
        for marker in (b"ng-live-scene", b"ng-live-track",
                       b"ng-live-scene__state", b"ng-scan-bars",
                       b"7-day scan activity", b"id=\"live-rows\"",
                       b"id=\"dashboard-events\"", b"id=\"ng-scan-bars\"",
                       b"id=\"monitor-state\"", b"id=\"last-scan-label\""):
            self.assertIn(marker, dashboard.data)
        self.assertIn(b"Recently detected clients", dashboard.data)
        self.assertNotIn(b"NETWORK DIAGRAM", dashboard.data)
        devices = self.client.get("/devices")
        for marker in (b"Recently detected", b"All saved", b"Unknown", b"Trusted", b"Search devices"):
            self.assertIn(marker, devices.data)
        settings = self.client.get("/settings")
        self.assertIn(b'id="profile-interface"', settings.data)
        self.assertNotIn(b"data-adapter-select", settings.data)

    def test_unique_primary_controls_across_dashboard_networks_and_lab(self):
        self.login()
        self.make_profile()
        dashboard = self.client.get("/dashboard").data
        settings = self.client.get("/settings").data
        lab = self.client.get("/lab").data
        self.assertEqual(dashboard.count(b"data-scan-trigger"), 0)
        self.assertNotIn(b"SQLite", dashboard)
        self.assertNotIn(b"Scapy", dashboard)
        self.assertNotIn(b"data-scan-trigger", settings)
        self.assertEqual(dashboard.count(b"7-day scan activity"), 1)
        self.assertNotIn(b'id="dashboard-scans"', dashboard)
        self.assertNotIn(b"Open Real network lab", dashboard)
        self.assertEqual(settings.count(b'id="profile-interface"'), 1)
        self.assertNotIn(b"data-adapter-select", settings)
        self.assertNotIn(b"ng-setup-journey", settings)
        self.assertNotIn(b"ng-monitor-accordion", settings)
        self.assertEqual(lab.count(b'id="ng-lab-check-picker"'), 1)
        self.assertNotIn(b'ng-lab-quick-facts', lab)
        self.assertNotIn(b'ng-lab-simple__grid', lab)

    def test_device_review_moves_between_exclusive_groups_and_survives_scan(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        mac = "02:00:00:00:00:49"
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.49", "mac": mac,
                "device_name": "Real lab phone"
            }])
        self.assertIn(mac.encode(), self.client.get("/unknown").data)
        details = self.client.get("/unknown").data
        self.assertIn(b"data-mac-compact", details)
        self.assertIn(b"data-search-values", details)
        self.assertIn(b"Share iPhone steps", details)
        self.assertIn(b"Share Android steps", details)
        posted = self.client.post("/devices/approve", data={
            "_csrf": self.csrf(), "mac": mac, "name": "Verified Phone",
            "verification_mode": "OFF", "confirmed_mac": "yes",
            "confirmed_reconnected": "yes",
        }, follow_redirects=True)
        self.assertEqual(posted.status_code, 200)
        self.assertNotIn(mac.encode(), self.client.get("/unknown").data)
        self.assertIn(mac.encode(), self.client.get("/trusted").data)
        self.assertIn(mac.encode(), self.client.get("/devices?scope=all").data)
        self.assertIn(b"NOW TRUSTED", self.client.get("/alerts").data)
        self.assertIn(b"View trusted", self.client.get("/alerts").data)
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.77", "mac": mac,
                "device_name": "temporary hostname"
            }])
            self.assertEqual(con.execute(
                "SELECT COUNT(*) FROM devices WHERE mac=?", (mac,)
            ).fetchone()[0], 1)
            self.assertEqual(len(recent_alerts(con)), 1)
        status = self.client.get("/api/status").json
        self.assertEqual(status["trusted_count"], 1)
        self.assertEqual(status["unknown_count"], 0)
        self.assertEqual(status["router_confirmed_count"], 0)
        self.assertIn(b"192.168.68.77", self.client.get("/trusted").data)
        self.assertIn(b"Detected recently", self.client.get("/trusted").data)
        self.assertNotIn(b"Connected \xc2\xb7 AP verified", self.client.get("/trusted").data)

        revoked = self.client.post("/devices/untrust", data={
            "_csrf": self.csrf(), "mac": mac,
        }, follow_redirects=True)
        self.assertEqual(revoked.status_code, 200)
        self.assertIn(mac.encode(), self.client.get("/unknown").data)
        self.assertNotIn(mac.encode(), self.client.get("/trusted").data)

    def test_label_updates_do_not_change_trust_or_alert_evidence(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan, approve_device
        mac = "02:00:00:00:00:51"
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.51", "mac": mac,
            }])
            approve_device(con, mac, verification_mode="OFF",
                           confirmed_mac=True, confirmed_reconnected=True)
        # CSRF is required, including for seemingly cosmetic edits.
        self.assertEqual(self.client.post("/devices/label", data={
            "mac": mac, "name": "Office laptop",
        }).status_code, 400)
        response = self.client.post("/devices/label", data={
            "_csrf": self.csrf(), "mac": mac,
            "name": "Office laptop", "owner": "IT team", "return_view": "trusted",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Office laptop", response.data)
        self.assertIn(b"Trusted devices", response.data)
        with closing(connect(str(device_database(self.app)))) as con:
            current = inventory(con)
            self.assertEqual(len(current), 1)
            self.assertEqual(current[0]["name"], "Office laptop")
            self.assertEqual(current[0]["owner"], "IT team")
            self.assertEqual(current[0]["trust_status"], "TRUSTED")
            self.assertEqual(len(recent_alerts(con)), 1)
        self.assertNotIn(mac.encode(), self.client.get("/unknown").data)


    def test_confirmed_connected_filter_is_router_only_and_fresh(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        from netguard.wifi_presence import record_snapshot
        mac = "8a:6c:fd:f1:fc:84"
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [],
                        [{"ip": None, "mac": mac}])
            record_snapshot(con, [{"mac": mac, "ip": None, "ap_interface": "wlan0"}],
                            baseline=True, subnet="192.168.68.0/24")
        # Saving an AP event is not permission to label it connected if the
        # active profile is ARP-only (as on a generic TP-Link Deco).
        self.assertEqual(self.client.get("/api/status").json["router_confirmed_count"], 0)
        self.assertNotIn(mac.encode(), self.client.get("/devices?scope=connected").data)
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "OpenWrt", "model": "Lab AP",
            "gateway": "192.168.68.1", "network": "192.168.68.0/24",
            "mode": "openwrt_ssh", "ssh_user": "root", "ssh_port": "22",
        })
        connected = self.client.get("/devices?scope=connected")
        self.assertEqual(connected.status_code, 200)
        self.assertIn(mac.encode(), connected.data)
        self.assertEqual(self.client.get("/api/status").json["router_confirmed_count"], 1)
        self.assertIn(b"Connected", connected.data)
        with closing(connect(str(device_database(self.app)))) as con:
            con.execute(
                "UPDATE wifi_stations SET last_seen_utc='2020-01-01T00:00:00+00:00'"
            )
            con.commit()
        refreshed = self.client.get("/devices?scope=connected")
        self.assertNotIn(mac.encode(), refreshed.data)
        self.assertEqual(self.client.get("/api/status").json["router_confirmed_count"], 0)


    def test_recent_events_api_requires_login_and_displays_real_alerts(self):
        self.assertEqual(self.client.get("/api/recent-events").status_code, 302)
        self.login()
        self.make_profile()
        self.assertIn(b"No alerts yet", self.client.get("/api/recent-events").data)
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [
                {"ip": "192.168.68.66", "mac": "02:00:00:00:00:66", "device_name": "Lab device"}
            ])
        events = self.client.get("/api/recent-events")
        self.assertEqual(events.status_code, 200)
        self.assertIn(b"Unrecognized device", events.data)
        self.assertIn(b"Lab device", events.data)

    def test_live_revisions_follow_real_scans_unknown_events_and_profiles(self):
        self.assertEqual(self.client.get("/api/recent-scans").status_code, 302)
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan, approve_device
        before = self.client.get("/api/status").json
        self.assertEqual(before["alert_count"], 0)
        self.assertEqual(before["unknown_alert_count"], 0)
        self.assertEqual(before["latest_wifi_event_id"], 0)
        self.assertIsInstance(before["profile_id"], int)
        self.assertIn(b"No scans yet", self.client.get("/api/recent-scans").data)
        dashboard = self.client.get("/dashboard")
        self.assertIn(b'id="ng-scan-bars"', dashboard.data)
        self.assertIn(b"data-unknown-alert-count=\"0\"", dashboard.data)
        self.assertIn(b"data-profile-id", dashboard.data)
        self.assertIn(b"Administrator notifications", self.client.get("/alerts").data)

        mac = "02:00:00:00:00:65"
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.65", "mac": mac,
                "device_name": "Real Test Phone",
            }])
        first = self.client.get("/api/status").json
        self.assertEqual(first["alert_count"], 1)
        self.assertEqual(first["unknown_alert_count"], 1)
        self.assertIsNotNone(first["last_scan"]["id"])
        self.assertIn(b"192.168.68.0/24", self.client.get("/api/recent-scans").data)
        self.assertIn(b"1 observed", self.client.get("/api/recent-scans").data)

        with closing(connect(str(device_database(self.app)))) as con:
            approve_device(con, mac, name="Reviewed Phone",
                           verification_mode="OFF", confirmed_mac=True,
                           confirmed_reconnected=True)
        self.assertEqual(self.client.get("/api/status").json["unknown_alert_count"], 1)
        self.assertIn(b"First seen", self.client.get("/api/recent-events").data)
        self.assertIn(b"now Trusted", self.client.get("/api/recent-events").data)
        self.assertIn(b"NOW TRUSTED", self.client.get("/alerts").data)

        self.make_profile(name="Second Network", gateway="10.30.50.1",
                          network="10.30.50.0/24")
        # Adding a saved network does not select it automatically; the
        # administrator must explicitly activate the second profile.
        selected = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "select", "name": "Second Network",
        }, follow_redirects=True)
        self.assertEqual(selected.status_code, 200)
        second = self.client.get("/api/status").json
        self.assertNotEqual(first["profile_id"], second["profile_id"])
        self.assertEqual(second["alert_count"], 0)
        self.assertEqual(second["unknown_alert_count"], 0)
        self.assertIn(b"No scans yet", self.client.get("/api/recent-scans").data)
        self.assertNotIn(b"Real Test Phone", self.client.get("/api/device-rows?view=all").data)

    def test_7_day_scan_activity_is_real_authenticated_and_network_scoped(self):
        self.assertEqual(self.client.get("/api/scan-activity").status_code, 302)
        self.login()
        self.make_profile()
        empty = self.client.get("/api/scan-activity")
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(len(empty.json["days"]), 7)
        self.assertTrue(all(item["count"] == 0 for item in empty.json["days"]))
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.41",
                "mac": "02:00:00:00:00:41",
                "device_name": "Consent Lab Phone",
            }])
        actual = self.client.get("/api/scan-activity").json
        self.assertEqual(sum(item["count"] for item in actual["days"]), 1)
        self.assertTrue(all(item["max"] >= 1 for item in actual["days"]))
        self.make_profile(name="Separate Lab", gateway="10.30.50.1",
                          network="10.30.50.0/24")
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "select", "name": "Separate Lab",
        })
        separate = self.client.get("/api/scan-activity").json
        self.assertNotEqual(actual["profile_id"], separate["profile_id"])
        self.assertTrue(all(item["count"] == 0 for item in separate["days"]))

    def test_explicit_empty_profile_never_switches_database(self):
        self.login()
        self.make_profile()
        self.assertEqual(device_database(self.app, None).name, "netguard.sqlite3")
        self.assertNotEqual(device_database(self.app).name, "netguard.sqlite3")

    def test_activity_counts_more_than_recent_history_limit(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            for _ in range(65):
                ingest_scan(con, "192.168.68.0/24", [])
        days = self.client.get("/api/scan-activity").json["days"]
        self.assertEqual(sum(day["count"] for day in days), 65)

    def test_pending_scan_is_discarded_after_maintenance(self):
        self.login()
        self.make_profile()
        manager = self.app.extensions["netguard_scan"]
        with patch("netguard.web.services.threading.Thread") as factory, \
             patch.object(manager, "scan_once") as scan:
            self.assertTrue(manager.start_scan(rapid=True))
            worker = factory.call_args.kwargs["target"]
            with manager.maintenance():
                pass
            worker()
            scan.assert_not_called()
            self.assertFalse(manager.state()["running"])

    def test_dashboard_preview_uses_recent_device_time_not_trust_sort(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan, approve_device
        older = "02:00:00:00:00:42"
        newer = "02:00:00:00:00:43"
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.42", "mac": older, "device_name": "Older Phone"
            }])
            approve_device(con, older, name="Older Trusted",
                           verification_mode="OFF", confirmed_mac=True,
                           confirmed_reconnected=True)
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.43", "mac": newer, "device_name": "Newer Phone"
            }])
            # Inventory timestamps have second precision, so establish a
            # deterministic temporal ordering without a sleep or fake scan.
            with con:
                con.execute(
                    "UPDATE devices SET last_seen_utc=? WHERE mac=?",
                    ("2020-01-01T00:00:00+00:00", older),
                )
        rendered = self.client.get("/api/device-rows?view=preview").data
        self.assertIn(b"Newer Phone", rendered)
        self.assertNotIn(b"Older Trusted", rendered)
        self.assertIn(b"id=\"ng-scan-bars\"", self.client.get("/dashboard").data)


    def test_manual_scan_json_is_csrf_protected_and_stays_on_page(self):
        self.login()
        no_network = self.client.post("/scan", data={"_csrf": self.csrf()},
            headers={"Accept": "application/json"})
        self.assertEqual(no_network.status_code, 400)
        self.assertFalse(no_network.json["started"])
        self.make_profile()
        with patch.object(self.app.extensions["netguard_scan"], "start_scan", return_value=True) as scan:
            result = self.client.post("/scan", data={"_csrf": self.csrf()},
                headers={"Accept": "application/json"})
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json, {"started": True, "error": None})
            scan.assert_called_once_with()
        with patch.object(self.app.extensions["netguard_scan"], "start_scan", return_value=False):
            result = self.client.post("/scan", data={"_csrf": self.csrf()},
                headers={"Accept": "application/json"})
            self.assertEqual(result.status_code, 200)
            self.assertFalse(result.json["started"])
        self.assertEqual(self.client.post("/scan",
            headers={"Accept": "application/json"}).status_code, 400)

    def test_scanning_requires_configured_network(self):
        self.login()
        result = self.client.post("/scan", data={"_csrf": self.csrf()}, follow_redirects=True)
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Configure a router", result.data)

    @patch("netguard.network.psutil.net_if_addrs", return_value={})
    @patch("netguard.web.services.read_windows_evidence", return_value=[])
    def test_scanner_writes_real_observations_and_alerts(self, _windows, _adapters):
        self.login()
        self.make_profile()
        first = [{"ip": "192.168.68.120", "mac": "02:00:00:00:00:bc", "arp_passes_seen": 3}]
        enriched = [{
            "ip": "192.168.68.120", "mac": "02:00:00:00:00:bc",
            "device_name": "Test Laptop", "name_source": "network_lookup",
            "manufacturer": "Example OUI", "device_type": "Computer",
            "owner": None, "arp_passes_seen": 3,
        }]
        with patch("netguard.web.services.scan_adapter", return_value={"name": "Wi-Fi", "ip": "192.168.68.119"}) as adapter, \
             patch("netguard.web.services.scapy_interface", return_value=None), \
             patch("netguard.web.services.discover", return_value=first) as discover, \
             patch("netguard.web.services.enrich_devices", return_value=enriched):
            r = self.app.extensions["netguard_scan"].scan_once()
            self.assertEqual(r["observed_count"], 1)
            self.assertEqual(r["new_alerts"], 1)
            discover.assert_called_once()
            r2 = self.app.extensions["netguard_scan"].scan_once()
            self.assertEqual(r2["new_alerts"], 0)

        with closing(connect(str(device_database(self.app)))) as con:
            items = inventory(con)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["name"], "Test Laptop")
            self.assertEqual(items[0]["trust_status"], "UNKNOWN")
            self.assertEqual(len(recent_alerts(con)), 1)
        self.assertIn(b"Test Laptop", self.client.get("/unknown").data)
        self.assertIn(b"Test Laptop", self.client.get("/devices").data)
        self.assertIn(b"Test Laptop", self.client.get("/devices?scope=all").data)
        self.assertIn(b"Test Laptop", self.client.get("/alerts").data)
        self.assertIn(b"#2", self.client.get("/history").data)

    def test_windows_hotspot_scan_counts_remote_clients_not_host_or_gateway(self):
        self.login()
        self.make_profile(
            name="Windows Hotspot", network="192.168.137.0/24",
            gateway="192.168.137.1",
        )
        responses = [
            {"ip": "192.168.137.1", "mac": "02:10:20:30:40:50", "device_name": "My Laptop"},
            {"ip": "192.168.137.8", "mac": "00:22:33:44:55:66", "device_name": "Local Adapter"},
            {"ip": "192.168.137.2", "mac": "02:aa:bb:cc:dd:02", "device_name": "Test Phone"},
        ]
        with patch(
            "netguard.web.services.scan_adapter",
            return_value={"name": "Local Area Connection* 13", "ip": "192.168.137.1"},
        ), patch(
            "netguard.web.services.local_infrastructure_identities",
            return_value=({"192.168.137.1"}, {"00:22:33:44:55:66"}),
        ), patch(
            "netguard.web.services.scapy_interface", return_value=None
        ), patch(
            "netguard.web.services.discover", return_value=responses
        ), patch(
            "netguard.web.services.enrich_devices", return_value=responses
        ):
            scan = self.app.extensions["netguard_scan"].scan_once()
        self.assertEqual(scan["observed_count"], 1)
        self.assertEqual(scan["new_alerts"], 1)
        status = self.client.get("/api/status").json
        self.assertEqual(status["inventory_count"], 1)
        self.assertEqual(status["unknown_count"], 1)
        self.assertEqual(status["observed_count"], 1)
        rows = self.client.get("/devices").data
        self.assertIn(b"Test Phone", rows)
        self.assertNotIn(b"My Laptop", rows)
        self.assertNotIn(b"Local Adapter", rows)
        with closing(connect(str(device_database(self.app)))) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM devices").fetchone()[0], 1)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
            # Historical local artifacts from earlier versions are filtered
            # from client inventory, but never silently erased from the audit.
            from netguard.inventory import ingest_scan
            ingest_scan(con, "192.168.137.0/24", [
                {"ip": "192.168.137.1", "mac": "02:10:20:30:40:50"},
            ])
        after = self.client.get("/api/status").json
        self.assertEqual(after["inventory_count"], 1)
        self.assertEqual(after["unknown_count"], 1)

    def test_monitor_uses_full_configured_sweeps_and_retains_first_seen_alert(self):
        self.login()
        self.make_profile()
        first = [{"ip": "192.168.68.44", "mac": "02:00:00:00:00:44", "arp_passes_seen": 1}]
        with patch("netguard.web.services.scan_adapter", return_value={"name": "Wi-Fi", "ip": "192.168.68.119"}), \
             patch("netguard.web.services.scapy_interface", return_value=None), \
             patch("netguard.web.services.discover", return_value=first) as probe, \
             patch("netguard.web.services.enrich_devices", return_value=[
                 {"ip": "192.168.68.44", "mac": "02:00:00:00:00:44",
                  "arp_passes_seen": 1, "device_name": "Test Phone", "name_source": "network_lookup"}
             ]):
            manager = self.app.extensions["netguard_scan"]
            first_run = manager.scan_once(rapid=True)
            second_run = manager.scan_once(rapid=True)
            self.assertEqual(first_run["new_alerts"], 1)
            self.assertEqual(second_run["new_alerts"], 0)
            self.assertEqual(probe.call_args.args[2:], (3.0, 3))
            self.assertEqual(probe.call_count, 2)
        with closing(connect(str(device_database(self.app)))) as db:
            self.assertEqual(len(inventory(db)), 1)
            self.assertEqual(len(recent_alerts(db)), 1)

    def test_openwrt_mode_is_explicit_and_wifi_ui_uses_real_database_only(self):
        self.login()
        self.make_profile()
        self.assertIn(b"Direct Wi-Fi association monitoring is not enabled",
                      self.client.get("/wifi").data)
        self.assertEqual(self.client.get("/api/wifi-fragment").status_code, 200)
        edit = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "OpenWrt",
            "model": "Router", "gateway": "192.168.68.1",
            "network": "192.168.68.0/24", "mode": "openwrt_ssh",
            "ssh_user": "root", "ssh_port": "22",
        }, follow_redirects=True)
        self.assertEqual(edit.status_code, 200)
        self.assertIn(b"Router integration (OpenWrt)", edit.data)
        wifi = self.client.get("/wifi")
        self.assertEqual(wifi.status_code, 200)
        self.assertIn(b"Waiting for the first successful OpenWrt", wifi.data)
        self.assertIn(b"No Wi-Fi join or leave event", wifi.data)
        self.assertNotIn(b"192.168.68.99", wifi.data)

    def test_wifi_status_is_not_inherited_after_network_switch(self):
        self.login()
        self.make_profile()
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "OpenWrt", "model": "Router",
            "gateway": "192.168.68.1", "network": "192.168.68.0/24",
            "mode": "openwrt_ssh", "ssh_user": "root", "ssh_port": "22",
        })
        manager = self.app.extensions["netguard_scan"]
        with patch("netguard.web.services.read_associated_clients", return_value=[]), \
             patch("netguard.web.services.scan_adapter", return_value={
                 "name": "Wi-Fi", "ip": "192.168.68.124"
             }), \
             patch("netguard.web.services.scapy_interface", return_value=None), \
             patch("netguard.web.services.discover", return_value=[]), \
             patch("netguard.web.services.enrich_devices", return_value=[]):
            manager.scan_once(rapid=True)
        self.assertIn(b"Router snapshot received successfully",
                      self.client.get("/wifi").data)

        self.make_profile(name="Other Network", network="10.20.30.0/24",
                          gateway="10.20.30.1")
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Other Network",
            "new_name": "Other Network", "vendor": "OpenWrt",
            "model": "Router", "gateway": "10.20.30.1",
            "network": "10.20.30.0/24", "mode": "openwrt_ssh",
            "ssh_user": "root", "ssh_port": "22",
        })
        wifi = self.client.get("/wifi").data
        self.assertIn(b"Waiting for the first successful OpenWrt", wifi)
        self.assertNotIn(b"Router snapshot received successfully", wifi)
        self.assertIsNone(
            self.app.extensions["netguard_scan"].state()["last_error"]
        )

    def test_openwrt_live_station_events_are_separate_from_arp(self):
        self.login()
        self.make_profile()
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "OpenWrt",
            "model": "Router", "gateway": "192.168.68.1",
            "network": "192.168.68.0/24", "mode": "openwrt_ssh",
            "ssh_user": "root", "ssh_port": "22",
        })
        manager = self.app.extensions["netguard_scan"]
        from netguard.wifi_presence import record_snapshot, record_hostapd_event
        with patch("netguard.web.services.read_associated_clients", return_value=[{
            "mac": "8a:6c:fd:f1:fc:84", "ip": None,
            "ap_interface": "hostapd.wlan0", "authenticated": True,
        }]), patch("netguard.web.services.scan_adapter", return_value={
            "name": "Wi-Fi", "ip": "192.168.68.124",
        }), patch("netguard.web.services.scapy_interface", return_value=None), \
             patch("netguard.web.services.discover", return_value=[]), \
             patch("netguard.web.services.enrich_devices", return_value=[]):
            first = manager.scan_once(rapid=True)
        self.assertEqual(first["router_snapshot_count"], 1)
        wifi = self.client.get("/wifi")
        self.assertIn(b"8a:6c:fd:f1:fc:84", wifi.data)
        self.assertIn(b"Not reported by neighbor table", wifi.data)
        self.assertIn(b"Associated Wi-Fi clients (1)", wifi.data)
        unknown = self.client.get("/unknown")
        self.assertIn(b"8a:6c:fd:f1:fc:84", unknown.data)
        self.assertIn(b"IP not reported", unknown.data)
        self.assertEqual(self.client.get("/api/status").json["unknown_count"], 1)
        self.assertIn(b"New MAC reported without an IP; admin review required",
                      self.client.get("/alerts").data)
        with closing(connect(str(device_database(self.app)))) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM devices").fetchone()[0], 1)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM wifi_events").fetchone()[0], 0)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
            self.assertIsNone(con.execute("SELECT last_ip FROM devices").fetchone()[0])
            record_hostapd_event(con, {
                "mac": "8a:6c:fd:f1:fc:84",
                "event_type": "DISCONNECTED", "source": "HOSTAPD_LIVE_LOG",
                "ap_interface": "wlan0",
            })
        fragment = self.client.get("/api/wifi-fragment")
        self.assertIn(b"Router hostapd event", fragment.data)
        self.assertIn(b"Wi-Fi disconnected", fragment.data)

    def test_scan_errors_and_success_are_scoped_to_active_network(self):
        self.login()
        self.make_profile()
        from netguard.web.services import active_router
        manager = self.app.extensions["netguard_scan"]
        first_profile = active_router(self.app)
        manager._scan_status_profile_id = int(first_profile["id"])
        manager._last_error = "ValueError: Adapter disconnected on Test Network"
        manager._last_success = "2026-11-14T01:00:00+00:00"
        manager._last_scan_id = 9
        visible = self.client.get("/api/status").json["scan"]
        self.assertIn("Adapter disconnected", visible["last_error"])
        self.assertEqual(visible["last_scan_id"], 9)

        # Selection of another profile cannot inherit the old result even if
        # the manager has not started a scan on the new network yet.
        scoped = manager.state_for_profile({"id": int(first_profile["id"]) + 1})
        self.assertIsNone(scoped["last_error"])
        self.assertIsNone(scoped["last_success_utc"])
        self.assertIsNone(scoped["last_scan_id"])
        self.assertEqual(manager.state()["last_scan_id"], 9)

        self.make_profile(name="Other Network", network="10.20.30.0/24",
                          gateway="10.20.30.1")
        selected = self.client.get("/api/status").json["scan"]
        self.assertIsNone(selected["last_error"])
        self.assertIsNone(selected["last_success_utc"])
        self.assertIsNone(selected["last_scan_id"])
        self.assertNotIn(b"Adapter disconnected",
                         self.client.get("/dashboard").data)
        # Profile reconfiguration may reset manager history, and must never
        # render the previous profile's failure as a current scan error.
        self.assertIsNone(self.client.get("/api/status").json["scan"]["last_error"])

    def test_repeated_environmental_scan_failure_logs_once_and_recovers(self):
        self.login()
        self.make_profile()
        manager = self.app.extensions["netguard_scan"]
        with patch("netguard.web.services.threading.Thread") as factory, \
             patch.object(manager, "scan_once", side_effect=[
                 ValueError("Disconnected Wi-Fi adapter"),
                 ValueError("Disconnected Wi-Fi adapter"),
                 {"scan_id": 11, "at_utc": "2026-11-14T01:00:00+00:00"},
             ]), \
             patch.object(self.app.logger, "warning") as warning, \
             patch.object(self.app.logger, "exception") as exception:
            for _ in range(3):
                self.assertTrue(manager.start_scan(rapid=True))
                worker = factory.call_args.kwargs["target"]
                worker()
            self.assertEqual(warning.call_count, 1)
            exception.assert_not_called()
        self.assertIsNone(manager.state()["last_error"])
        self.assertEqual(manager.state()["last_scan_id"], 11)
        self.assertEqual(manager.state()["scan_status_profile_id"], 1)


    def test_openwrt_ssh_is_not_contacted_with_wrong_local_adapter(self):
        self.login()
        self.make_profile()
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "OpenWrt",
            "gateway": "192.168.68.1", "network": "192.168.68.0/24",
            "mode": "openwrt_ssh", "interface": "Disconnected Wi-Fi",
        })
        with patch("netguard.web.services.scan_adapter",
                   side_effect=ValueError("Active adapter mismatch")) as adapter, \
             patch("netguard.web.services.read_associated_clients") as ssh:
            with self.assertRaisesRegex(ValueError, "Active adapter mismatch"):
                self.app.extensions["netguard_scan"].scan_once(rapid=True)
            adapter.assert_called_once()
            ssh.assert_not_called()
        with closing(connect(str(device_database(self.app)))) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM scans").fetchone()[0], 0)

    def test_lab_uses_one_evidence_workflow_without_repeating_network_settings(self):
        self.login()
        self.make_profile()
        local = [{
            "name": "Wi-Fi", "ip": "192.168.68.124",
            "network": "192.168.68.0/24",
            "actual_network": "192.168.68.0/24",
            "subnet_mask": "255.255.255.0",
            "limited": False, "gateway": "192.168.68.1",
        }]
        with patch("netguard.web.routes.active_ipv4_adapters", return_value=local):
            lab = self.client.get("/lab")
        self.assertEqual(lab.status_code, 200)
        self.assertIn(b"Physical acceptance checklist", lab.data)
        self.assertIn(b'id="ng-lab-check-picker"', lab.data)
        self.assertIn(b"0 / 15", lab.data)
        self.assertNotIn(b'id="preflight-refresh"', lab.data)
        self.assertNotIn(b"Network readiness details", lab.data)
        self.assertNotIn(b"Test a real device in 3 steps", lab.data)
        self.assertEqual(
            self.client.get("/api/status").json["inventory_count"], 0
        )
        # These diagnostics must not mark lab checkboxes as completed.
        with closing(connect(str(device_database(self.app)))) as con:
            from netguard.lab_acceptance import acceptance_report
            report = acceptance_report(con)
            self.assertEqual(report["operator_passed"], 0)


    def test_status_reports_monitor_interval_without_faking_presence(self):
        self.login()
        self.make_profile()
        manager = self.app.extensions["netguard_scan"]
        manager.monitor_enabled = True
        manager.interval_seconds = 10
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["scan"]["monitor_interval_seconds"], 10)
        self.assertEqual(response.json["scan"]["scan_phase"], "idle")
        self.assertEqual(response.json["observed_count"], 0)
        self.assertEqual(response.json["inventory_count"], 0)

    def test_partial_rows_are_login_protected_and_view_scoped(self):
        self.assertEqual(self.client.get("/api/device-rows?view=all").status_code, 302)
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.44", "mac": "02:00:00:00:00:44",
                "device_name": "<test-device>", "name_source": "network_lookup",
            }])
        all_rows = self.client.get("/api/device-rows?view=all")
        self.assertEqual(all_rows.status_code, 200)
        self.assertIn(b"02:00:00:00:00:44", all_rows.data)
        self.assertNotIn(b"<test-device>", all_rows.data)
        self.assertIn(b"&lt;test-device&gt;", all_rows.data)
        self.assertIn(b'name="_csrf"', all_rows.data)
        unknown = self.client.get("/api/device-rows?view=unknown")
        trusted = self.client.get("/api/device-rows?view=trusted")
        self.assertIn(b"02:00:00:00:00:44", unknown.data)
        self.assertIn(b"02:00:00:00:00:44", self.client.get("/api/device-rows?view=recent").data)
        self.assertNotIn(b"02:00:00:00:00:44", trusted.data)
        preview = self.client.get("/api/device-rows?view=preview")
        self.assertIn(b"02:00:00:00:00:44", preview.data)
        self.assertEqual(self.client.get("/api/device-rows?view=invalid").status_code, 400)

    def test_recent_client_scope_survives_a_missed_scan_without_losing_history(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [
                {"ip": "192.168.68.33", "mac": "02:00:00:00:00:33", "device_name": "OldPhone"},
            ])
            # The second actual scan misses OldPhone. A single missing ARP
            # reply must NOT remove it from the recently detected view.
            ingest_scan(con, "192.168.68.0/24", [
                {"ip": "192.168.68.44", "mac": "02:00:00:00:00:44", "device_name": "NewPhone"},
            ])
        recent = self.client.get("/devices")
        saved = self.client.get("/devices?scope=all")
        self.assertIn(b"NewPhone", recent.data)
        self.assertIn(b"OldPhone", recent.data)
        self.assertIn(b"OldPhone", saved.data)
        self.assertIn(b"NewPhone", saved.data)
        self.assertEqual(self.client.get("/devices?scope=wrong").status_code, 400)
        self.assertIn(b"OldPhone", self.client.get("/api/device-rows?view=recent").data)
        self.assertEqual(self.client.get("/api/status").json["observed_count"], 2)
        with closing(connect(str(device_database(self.app)))) as con:
            with con:
                con.execute(
                    "UPDATE devices SET last_seen_utc=? WHERE mac=?",
                    ("2020-01-01T00:00:00+00:00", "02:00:00:00:00:33"),
                )
        self.assertNotIn(b"OldPhone", self.client.get("/devices").data)
        self.assertNotIn(b"OldPhone", self.client.get("/devices?scope=recent").data)
        self.assertIn(b"OldPhone", self.client.get("/devices?scope=all").data)
        self.assertEqual(self.client.get("/api/status").json["observed_count"], 1)
        status = self.client.get("/api/status").json
        self.assertEqual(status["unknown_count"], 2)
        self.assertEqual(status["recent_unknown_count"], 1)
        self.assertNotIn(b"OldPhone", self.client.get("/unknown").data)
        self.assertIn(b"OldPhone", self.client.get("/devices?scope=archived").data)
        self.assertIn(b"OldPhone", self.client.get("/api/device-rows?view=archived").data)
        self.assertEqual(status["archived_unknown_count"], 1)
        self.assertEqual(status["review_unknown_count"], 1)
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [
                {"ip": "192.168.68.33", "mac": "02:00:00:00:00:33", "device_name": "OldPhone"},
            ])
        self.assertIn(b"OldPhone", self.client.get("/unknown").data)
        self.assertNotIn(b"OldPhone", self.client.get("/devices?scope=archived").data)

    def test_status_provides_scan_timestamp(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.55", "mac": "02:00:00:00:00:55",
            }])
        d = self.client.get("/api/status").json
        self.assertEqual(d["observed_count"], 1)
        self.assertEqual(d["network"], "192.168.68.0/24")
        self.assertIsNotNone(d["latest_scan_time"])

    def test_approve_and_untrust_work_from_web(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.22", "mac": "02:00:00:00:00:22",
            }])
        r = self.client.post("/devices/approve", data={
            "_csrf": self.csrf(), "mac": "02:00:00:00:00:22",
            "name": "Office Computer", "owner": "IT",
            "verification_mode": "OFF", "confirmed_mac": "yes",
            "confirmed_reconnected": "yes",
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Device added to Trusted", r.data)
        self.assertIn(b"Office Computer", self.client.get("/trusted").data)
        r = self.client.post("/devices/untrust", data={
            "_csrf": self.csrf(), "mac": "02:00:00:00:00:22",
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Device moved to Unknown", r.data)
        with closing(connect(str(device_database(self.app)))) as con:
            self.assertEqual(inventory(con)[0]["trust_status"], "UNKNOWN")

    def test_web_approval_rejects_unverified_or_rotating_identifiers(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.88", "mac": "8a:6c:fd:f1:fc:84",
            }])
        response = self.client.post("/devices/approve", data={
            "_csrf": self.csrf(), "mac": "8a:6c:fd:f1:fc:84",
            "name": "Phone",
        }, follow_redirects=True)
        self.assertIn(b"Confirm Private/Random MAC", response.data)
        response = self.client.post("/devices/approve", data={
            "_csrf": self.csrf(), "mac": "8a:6c:fd:f1:fc:84",
            "verification_mode": "FIXED",
            "confirmed_mac": "yes", "confirmed_reconnected": "yes",
        }, follow_redirects=True)
        self.assertIn(b"requires Private/Random MAC set to Off", response.data)
        self.assertIn(b"Possible private MAC", self.client.get("/unknown").data)
        with closing(connect(str(device_database(self.app)))) as con:
            self.assertEqual(inventory(con)[0]["trust_status"], "UNKNOWN")
        policy = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "Lab", "model": "MVP",
            "gateway": "192.168.68.1", "network": "192.168.68.0/24",
            "mode": "arp", "trust_policy": "OFF_OR_FIXED",
            "ssid": "TestSSID",
        }, follow_redirects=True)
        self.assertIn(b"TestSSID", policy.data)
        response = self.client.post("/devices/approve", data={
            "_csrf": self.csrf(), "mac": "8a:6c:fd:f1:fc:84",
            "verification_mode": "FIXED",
            "confirmed_mac": "yes", "confirmed_reconnected": "yes",
        }, follow_redirects=True)
        self.assertIn(b"Device added to Trusted", response.data)
        with closing(connect(str(device_database(self.app)))) as con:
            d = inventory(con)[0]
            self.assertEqual(d["verification_mode"], "FIXED")
            self.assertEqual(d["trust_status"], "TRUSTED")
        settings = self.client.get("/settings")
        self.assertIn(b"Subnet Mask", settings.data)
        self.assertIn(b"255.255.255.0", settings.data)
        self.assertIn(b"Host IPv4", settings.data)

    def test_stricter_network_policy_rejects_prior_fixed_approval(self):
        self.login()
        self.make_profile()
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "Lab", "model": "MVP",
            "gateway": "192.168.68.1", "network": "192.168.68.0/24",
            "mode": "arp", "trust_policy": "OFF_OR_FIXED",
        })
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.99", "mac": "8a:6c:fd:f1:fc:85",
                "device_name": "Consent phone",
            }])
        self.client.post("/devices/approve", data={
            "_csrf": self.csrf(), "mac": "8a:6c:fd:f1:fc:85",
            "verification_mode": "FIXED", "confirmed_mac": "yes",
            "confirmed_reconnected": "yes",
        })
        self.assertIn(b"Consent phone", self.client.get("/trusted").data)
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "Test Network", "vendor": "Lab", "model": "MVP",
            "gateway": "192.168.68.1", "network": "192.168.68.0/24",
            "mode": "arp", "trust_policy": "OFF_ONLY",
        })
        self.assertIn(b"Consent phone", self.client.get("/unknown").data)
        self.assertNotIn(b"Consent phone", self.client.get("/trusted").data)
        self.assertEqual(self.client.get("/api/status").json["trusted_count"], 0)

    def test_networks_are_isolated_when_switching(self):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        from netguard.profiles import active_profile, open_profiles
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.119", "mac": "02:00:00:00:00:bc",
            }])
        self.make_profile(name="Second Network", network="10.20.30.0/24", gateway="10.20.30.1")
        switch = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "select", "name": "Second Network",
        }, follow_redirects=True)
        self.assertEqual(switch.status_code, 200)
        self.assertEqual(self.client.get("/api/status").json["inventory_count"], 0)
        with closing(open_profiles(str(self.app.config["PROFILES_DB"]))) as con:
            self.assertEqual(active_profile(con)["name"], "Second Network")

    def test_security_headers_present(self):
        self.login()
        response = self.client.get("/dashboard")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    @patch("netguard.network.psutil.net_if_addrs", return_value={})
    def test_network_name_can_be_edited_without_losing_observations(self, _adapters):
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.119", "mac": "02:00:00:00:00:bc",
            }])
        update = self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "edit", "name": "Test Network",
            "new_name": "My Home Wi-Fi", "vendor": "Unknown",
            "model": "", "gateway": "192.168.68.1", "mode": "arp",
        }, follow_redirects=True)
        self.assertEqual(update.status_code, 200)
        self.assertIn(b"My Home Wi-Fi", update.data)
        self.assertEqual(self.client.get("/api/status").json["inventory_count"], 1)

    def test_preflight_endpoint_requires_login_and_reports_actual_adapter_only(self):
        self.assertEqual(self.client.get("/api/network-preflight").status_code, 302)
        self.login()
        self.make_profile()
        from unittest.mock import patch
        with patch("netguard.web.routes.active_ipv4_adapters", return_value=[{
            "name": "Wi-Fi", "ip": "192.168.68.124",
            "network": "192.168.68.0/24",
            "actual_network": "192.168.68.0/24",
            "subnet_mask": "255.255.255.0",
        }]):
            response = self.client.get("/api/network-preflight")
            settings = self.client.get("/settings")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json["ready_to_try_scan"])
        checks = {item["key"]: item for item in response.json["checks"]}
        self.assertEqual(checks["capture"]["status"], "not_tested")
        self.assertIn(b"Network readiness", settings.data)
        self.assertIn(b"Local settings and recent discovery evidence", settings.data)

    def test_scan_export_is_real_authenticated_and_omits_device_identifiers(self):
        self.assertEqual(self.client.get("/export/scan-history.csv").status_code, 302)
        self.login()
        self.make_profile()
        from netguard.inventory import ingest_scan
        empty = self.client.get("/export/scan-history.csv")
        self.assertEqual(empty.status_code, 200)
        self.assertIn(b"scan_id,scanned_at_utc", empty.data)
        self.assertNotIn(b"192.168.68.33", empty.data)
        with closing(connect(str(device_database(self.app)))) as con:
            ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.33",
                "mac": "02:00:00:00:00:33",
                "device_name": "My private phone",
            }])
            ingest_scan(con, "192.168.68.0/24", [])
        response = self.client.get("/export/scan-history.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment;", response.headers["Content-Disposition"])
        rows = response.data.decode("utf-8").splitlines()
        self.assertEqual(len(rows), 3)
        self.assertIn("192.168.68.0/24", rows[1])
        self.assertIn(",1", rows[2])
        self.assertNotIn("02:00:00:00:00:33", response.data.decode("utf-8"))
        self.assertNotIn("My private phone", response.data.decode("utf-8"))

    def test_physical_lab_auth_and_empty_record_are_not_fake_passes(self):
        for path in ("/lab", "/lab/export.csv"):
            self.assertEqual(self.client.get(path).status_code, 302)
        self.assertEqual(self.client.post("/lab/check", data={
            "check_id": "LAB-01", "status": "PASS", "note": "verified",
        }).status_code, 400)
        self.login()
        no_profile = self.client.get("/lab")
        self.assertIn(b"Connect an authorized network first", no_profile.data)
        self.assertEqual(self.client.get("/lab/export.csv").status_code, 400)
        self.make_profile()
        page = self.client.get("/lab")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"PHYSICAL ACCEPTANCE", page.data)
        self.assertIn(b'<span class="ng-lab-progress">0 / 15</span>', page.data)
        self.assertIn(b"No simulated evidence", page.data)
        self.assertIn(b"LAB-03", page.data)

    def test_physical_lab_requires_operator_notes_and_valid_scan(self):
        self.login()
        self.make_profile()
        denied = self.client.post("/lab/check", data={
            "_csrf": self.csrf(), "check_id": "LAB-03",
            "status": "PASS", "note": "Observed two actual phones.",
        }, follow_redirects=True)
        self.assertIn(b"must link to a real saved scan", denied.data)
        from netguard.inventory import ingest_scan
        with closing(connect(str(device_database(self.app)))) as con:
            real_scan_id, _ = ingest_scan(con, "192.168.68.0/24", [{
                "ip": "192.168.68.44", "mac": "02:00:00:00:00:44",
            }])
        saved = self.client.post("/lab/check", data={
            "_csrf": self.csrf(), "check_id": "LAB-03",
            "status": "PASS", "note": "MAC verified on the phone.",
            "scan_id": str(real_scan_id),
        }, follow_redirects=True)
        self.assertIn(b"Operator result recorded", saved.data)
        self.assertIn(b'<span class="ng-lab-progress">1 / 15</span>', saved.data)
        exported = self.client.get("/lab/export.csv")
        self.assertEqual(exported.status_code, 200)
        self.assertIn(b"LAB-03", exported.data)
        self.assertIn(b"PASS", exported.data)
        self.assertNotIn(b"02:00:00:00:00:44", exported.data)
        self.assertNotIn(b"MAC verified on the phone.", exported.data)

    def test_physical_lab_does_not_mix_network_records(self):
        self.login()
        self.make_profile()
        self.client.post("/lab/check", data={
            "_csrf": self.csrf(), "check_id": "LAB-01",
            "status": "PASS", "note": "Matched the gateway in Windows.",
        })
        self.assertIn(b'<span class="ng-lab-progress">1 / 15</span>', self.client.get("/lab").data)
        self.make_profile("Other Network", "10.20.30.0/24", "10.20.30.1")
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "select", "name": "Other Network",
        })
        self.assertIn(b'<span class="ng-lab-progress">0 / 15</span>', self.client.get("/lab").data)
        self.assertNotIn(b"Matched the gateway in Windows.", self.client.get("/lab/export.csv").data)
        self.client.post("/settings/router", data={
            "_csrf": self.csrf(), "action": "select", "name": "Test Network",
        })
        self.assertIn(b'<span class="ng-lab-progress">1 / 15</span>', self.client.get("/lab").data)

    def test_dashboard_has_scan_error_container(self):
        self.login()
        self.make_profile()
        r = self.client.get("/dashboard")
        self.assertIn(b'id="scan-error"', r.data)

    def test_logout_revokes_session(self):
        self.login()
        self.assertEqual(self.client.post(
            "/logout", data={"_csrf": self.csrf()}
        ).status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)


if __name__ == "__main__":
    unittest.main()
