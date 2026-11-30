"""Session revocation and local HTTP hardening regression tests."""
import tempfile
import unittest
from pathlib import Path
from netguard.web import create_app
from netguard.web.auth import create_admin


class SessionSecurityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.app = create_app({"TESTING":True, "DATA_DIR":Path(self.directory.name)})
        create_admin(self.app.config["AUTH_DB"], "operator", "SecureTestPassword!123")
        self.client = self.app.test_client()

    def login(self):
        self.client.get("/login")
        with self.client.session_transaction() as session:
            token = session["_csrf"]
        self.client.post("/login", data={"username":"operator","password":"SecureTestPassword!123","_csrf":token})
        self.client.get("/dashboard")

    def test_logout_revokes_copied_cookie(self):
        self.login()
        name = self.app.config["SESSION_COOKIE_NAME"]
        cookie = self.client.get_cookie(name).value
        with self.client.session_transaction() as session:
            token = session["_csrf"]
        self.client.post("/logout", data={"_csrf":token})
        other = self.app.test_client()
        other.set_cookie(name,cookie)
        self.assertEqual(other.get("/api/status").status_code,302)

    def test_password_change_revokes_existing_session(self):
        self.login()
        create_admin(self.app.config["AUTH_DB"],"operator","DifferentSecurePassword!456")
        self.assertEqual(self.client.get("/api/status").status_code,302)

    def test_untrusted_host_is_rejected(self):
        self.assertEqual(self.client.get("/login",headers={"Host":"untrusted.example"}).status_code,400)

    def test_missing_csrf_blocks_authenticated_mutation(self):
        self.login()
        self.assertEqual(self.client.post("/logout").status_code,400)
        self.assertEqual(self.client.get("/api/status").status_code,200)

    def test_maintenance_rejects_unauthenticated_and_missing_csrf(self):
        self.assertEqual(self.client.get("/alerts?fragment=1").status_code,302)
        self.login()
        self.assertEqual(self.client.post("/settings/maintenance",data={"action":"backup"}).status_code,400)
        popup=self.client.get("/alerts?fragment=1")
        self.assertEqual(popup.status_code,200)
        self.assertNotIn(b"<!DOCTYPE html>",popup.data)
        self.assertNotIn(b"Administrator email",popup.data)
        self.assertNotIn(b"Mobile notifications (Telegram)",popup.data)
