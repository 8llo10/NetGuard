"""Alert cooldown and delivery state regression checks."""
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from netguard.inventory import connect, ingest_scan, recent_alerts
from netguard.notifications import dispatch_one, notification_content, DeliveryRateLimited, send_telegram


class NotificationTests(unittest.TestCase):
    def test_cooldown_persistence_and_single_delivery(self):
        mac = "02:00:00:00:00:42"
        observations = [{"mac": mac, "ip": "192.168.1.42"}]
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "inventory.sqlite3")
            def scan(stamp):
                with closing(connect(path)) as con, patch("netguard.inventory.utc_now", return_value=stamp):
                    ingest_scan(con, "192.168.1.0/24", observations, email_enabled=True)
            scan("2026-11-29T10:00:00+00:00")
            scan("2026-11-30T09:59:59+00:00")
            with closing(connect(path)) as con:
                self.assertEqual(len(recent_alerts(con)), 1)
                delivered = []
                self.assertTrue(dispatch_one(con, delivered.append))
                self.assertFalse(dispatch_one(con, delivered.append))
                self.assertEqual(len(delivered), 1)
                self.assertEqual(recent_alerts(con)[0]["email_status"], "SENT")
            scan("2026-11-30T10:00:00+00:00")
            with closing(connect(path)) as con:
                self.assertEqual(recent_alerts(con)[0]["event_type"], "UNKNOWN_DEVICE_REMINDER")
                self.assertEqual(len(recent_alerts(con)), 2)
                with con:
                    con.execute("UPDATE devices SET trust_status='TRUSTED' WHERE mac=?", (mac,))
                self.assertFalse(dispatch_one(con, delivered.append))
                self.assertEqual(recent_alerts(con)[0]["email_status"], "CANCELLED")
            scan("2026-12-01T10:00:00+00:00")
            with closing(connect(path)) as con:
                self.assertEqual(len(recent_alerts(con)), 2)

    def test_ambiguous_delivery_is_not_resent(self):
        with tempfile.TemporaryDirectory() as directory:
            with closing(connect(str(Path(directory) / "inventory.sqlite3"))) as con:
                ingest_scan(con, "192.168.1.0/24",
                            [{"mac": "02:00:00:00:00:43", "ip": "192.168.1.43"}],
                            email_enabled=True)
                def fail(event):
                    raise OSError("connection lost")
                self.assertTrue(dispatch_one(con, fail))
                self.assertEqual(recent_alerts(con)[0]["email_status"], "UNCERTAIN")
                self.assertFalse(dispatch_one(con, fail))

    def test_desktop_queue_is_independent_and_persistent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "inventory.sqlite3")
            with closing(connect(path)) as con:
                ingest_scan(con, "192.168.1.0/24",
                            [{"mac": "02:00:00:00:00:44", "ip": "192.168.1.44"}],
                            desktop_enabled=True)
                self.assertEqual(recent_alerts(con)[0]["desktop_status"], "PENDING")
                self.assertEqual(recent_alerts(con)[0]["email_status"], "DISABLED")
            with closing(connect(path)) as con:
                submitted = []
                self.assertTrue(dispatch_one(con, submitted.append, channel="desktop"))
                self.assertFalse(dispatch_one(con, submitted.append, channel="desktop"))
                self.assertEqual(len(submitted), 1)
                self.assertEqual(recent_alerts(con)[0]["desktop_status"], "SENT")
                self.assertEqual(recent_alerts(con)[0]["email_status"], "DISABLED")

    def test_event_message_uses_original_observed_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            with closing(connect(str(Path(directory) / "inventory.sqlite3"))) as con:
                mac = "02:00:00:00:00:45"
                ingest_scan(con, "192.168.1.0/24", [{"mac": mac, "ip": "192.168.1.45"}],
                            desktop_enabled=True)
                ingest_scan(con, "192.168.1.0/24", [{"mac": mac, "ip": "192.168.1.46"}],
                            desktop_enabled=True)
                events = []
                self.assertTrue(dispatch_one(con, events.append, channel="desktop",
                                             profile_name="Office LAN"))
                title, body = notification_content(events[0])
                self.assertIn("New unapproved device", title)
                self.assertIn("Office LAN", body)
                self.assertIn("192.168.1.45", body)
                self.assertNotIn("192.168.1.46", body)
                self.assertIn(mac, body)
                self.assertIn("ARP reply", body)
                self.assertLessEqual(len(body), 255)
                _, email_body = notification_content(events[0], include_identifiers=False)
                self.assertNotIn(mac, email_body)
                self.assertNotIn("192.168.1.45", email_body)

    def test_reminder_and_test_are_distinct(self):
        title, body = notification_content({"event_type": "UNKNOWN_DEVICE_REMINDER",
                                             "created_at_utc": "2026-11-29T12:00:00+00:00"})
        self.assertIn("detected again", title)
        self.assertIn("IP: Not observed", body)
        self.assertIn("Unidentified", body)
        title, body = notification_content({"event_type": "TEST"})
        self.assertIn("test", title)
        self.assertIn("No security event", body)

    def test_mobile_queue_is_independent_and_rate_limit_is_deferred(self):
        with tempfile.TemporaryDirectory() as directory:
            with closing(connect(str(Path(directory) / "inventory.sqlite3"))) as con:
                ingest_scan(con, "192.168.1.0/24", [{"mac":"02:00:00:00:00:72","ip":"192.168.1.72"}], telegram_enabled=True)
                def limited(event):
                    raise DeliveryRateLimited(60)
                self.assertTrue(dispatch_one(con, limited, channel="telegram"))
                self.assertEqual(recent_alerts(con)[0]["telegram_status"], "RETRY")
                delivered = []
                self.assertFalse(dispatch_one(con, delivered.append, channel="telegram"))
                with con:
                    con.execute("UPDATE alerts SET telegram_next_utc='2000-01-01T00:00:00+00:00'")
                self.assertTrue(dispatch_one(con, delivered.append, channel="telegram"))
                self.assertEqual(recent_alerts(con)[0]["telegram_status"], "SENT")
                self.assertEqual(recent_alerts(con)[0]["desktop_status"], "DISABLED")
                self.assertFalse(dispatch_one(con, delivered.append, channel="telegram"))

    def test_telegram_request_is_private_and_does_not_enable_paid_sending(self):
        import json
        from unittest.mock import MagicMock
        event = {"event_type":"NEW_UNKNOWN_DEVICE","created_at_utc":"2026-11-30T06:00:00+00:00",
                 "mac":"02:00:00:00:00:73","observed_ip":"192.168.1.73"}
        with patch("netguard.notifications.telegram_config", return_value=("123:dummy-test-token","12345")), patch("netguard.notifications.build_opener") as opener:
            response = MagicMock()
            response.__enter__.return_value.read.return_value = b'{"ok":true}'
            opener.return_value.open.return_value = response
            send_telegram(event)
            request = opener.return_value.open.call_args.args[0]
            payload = json.loads(request.data)
            self.assertFalse(payload["allow_paid_broadcast"])
            self.assertNotIn(event["mac"],payload["text"])
            self.assertNotIn(event["observed_ip"],payload["text"])
