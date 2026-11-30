"""NetGuard unified design-system contract; no browser or LAN dependency."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from netguard.web import create_app


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "netguard" / "web" / "templates"
DESIGN = ROOT / "netguard" / "web" / "static" / "css" / "design-system.css"


class UnifiedDesignSystemTests(unittest.TestCase):
    def test_final_polish_uses_accessible_controls_and_real_scan_stages(self):
        shell = (TEMPLATES / "base.html").read_text(encoding="utf-8")
        login = (TEMPLATES / "login.html").read_text(encoding="utf-8")
        css = DESIGN.read_text(encoding="utf-8")
        js = (ROOT / "netguard/web/static/js/app.js").read_text(encoding="utf-8")
        ux = (ROOT / "netguard/web/static/js/ux-live.js").read_text(encoding="utf-8")
        self.assertIn('id="ng-alert-indicator" hidden', shell)
        self.assertIn('aria-haspopup="dialog"', shell)
        self.assertIn('id="ng-password-toggle"', login)
        self.assertIn('aria-pressed="false"', login)
        self.assertIn('passwordField.type = reveal', js)
        self.assertIn('fill.dataset.progress', ux)
        self.assertNotIn('fill.style.width', ux)
        self.assertIn('data-progress="100"', css)
        self.assertIn('prefers-reduced-motion:reduce', css)

    def test_shared_shell_loads_one_canonical_override_last(self):
        html = (TEMPLATES / "base.html").read_text(encoding="utf-8")
        self.assertEqual(html.count("design-system.css"), 1)
        self.assertLess(html.index("app.css"), html.index("clean.css"))
        self.assertLess(html.index("clean.css"), html.index("design-system.css"))
        self.assertIn('<meta name="theme-color" content="#354a37">', html)
        for name in (
            "login.html", "dashboard.html", "devices.html",
            "alerts.html", "history.html", "settings.html",
            "wifi.html", "lab.html",
        ):
            page = (TEMPLATES / name).read_text(encoding="utf-8")
            self.assertIn("extends 'base.html'", page, name)

    def test_core_colors_types_and_spacing_have_canonical_tokens(self):
        css = DESIGN.read_text(encoding="utf-8")
        for token in (
            "--ng-font", "--ng-canvas", "--ng-surface",
            "--ng-surface-subtle", "--ng-text-primary",
            "--ng-text-secondary", "--ng-border", "--ng-accent",
            "--ng-success", "--ng-warning", "--ng-danger",
            "--ng-radius-md", "--ng-space-4", "--ng-shadow",
            "--ng-speed",
        ):
            with self.subTest(token=token):
                self.assertIn(token + ":", css)
        self.assertIn("--plum: var(--ng-accent);", css)
        self.assertIn("background: var(--ng-canvas);", css)
        self.assertNotIn("@import", css)
        self.assertNotIn("@font-face", css)
        self.assertIn("color-scheme: light;", css)
        for theme_token in ("--ng-charcoal:#202522", "--ng-olive:#354a37",
                            "--ng-lime:#c4d878", "--ng-paper:#e9e5d9"):
            self.assertIn(theme_token, css)

    def test_shared_interaction_and_accessibility_rules(self):
        css = DESIGN.read_text(encoding="utf-8")
        for rule in (
            ":focus-visible", "outline-offset: 3px",
            ".nav-link {", "min-height: 44px",
            ".ng-ops-hero {", ".ng-approval-form",
            ".ng-desktop-alert-settings", ".ng-login .auth-brand-panel",
            "@media (max-width: 740px)",
            "@media (max-width: 550px)",
            "@media (prefers-reduced-motion: reduce)",
            "@media (prefers-contrast: more)",
        ):
            with self.subTest(rule=rule):
                self.assertIn(rule, css)
        self.assertNotIn("animation: ngSignal", css)
        for compact_rule in (".ng-compact-summary {", ".ng-compact-workspace,",
                             ".ng-compact-panel__head {", ".ng-device-summary {",
                             ".ng-alert-quick-action {", ".ng-danger-accordion {",
                             "@media(max-width:620px)"):
            self.assertIn(compact_rule, css)
        self.assertNotIn(".ng-bento-board {", css)

    def test_device_review_uses_accessible_dialog_and_persistent_sort(self):
        template = (TEMPLATES / "devices.html").read_text(encoding="utf-8")
        partial = (TEMPLATES / "partials" / "device_rows.html").read_text(encoding="utf-8")
        script = (ROOT / "netguard" / "web" / "static" / "js" / "app.js").read_text(
            encoding="utf-8"
        )
        css = DESIGN.read_text(encoding="utf-8")
        for key in ("data-clear-search", "data-matches-count", "aria-keyshortcuts",
                    "data-device-sort"):
            self.assertIn(key, template)
        for key in ("data-device-ip", "data-device-name", "data-device-seen",
                    "review-details", "ng-device-details", "ng-review-guide"):
            self.assertIn(key, partial)
        for key in ("dialog.showModal()", "dialog.addEventListener(\"close\"",
                    "returnMarker.replaceWith(movedDetails)", "sortInventory()",
                    "filterTable.contains(summary)", "data-clear-search"):
            self.assertIn(key, script)
        for key in (".ng-device-dialog {", ".ng-device-dialog::backdrop",
                    ".ng-device-dialog__content", ".ng-device-sort {",
                    "@media(prefers-reduced-motion:reduce)"):
            self.assertIn(key, css)

    def test_bilingual_ui_switch_and_local_identifiers_contract(self):
        shell = (TEMPLATES / "base.html").read_text(encoding="utf-8")
        login = (TEMPLATES / "login.html").read_text(encoding="utf-8")
        js = (ROOT / "netguard" / "web" / "static" / "js" / "i18n.js").read_text(
            encoding="utf-8"
        )
        css = DESIGN.read_text(encoding="utf-8")
        self.assertIn('<html lang="en" dir="ltr">', shell)
        self.assertLess(shell.index("js/i18n.js"), shell.index("js/app.js"))
        for markup in (shell, login):
            self.assertIn('data-ui-language="en"', markup)
            self.assertIn('data-ui-language="ar"', markup)
            self.assertIn('aria-pressed="false"', markup)
        for key in (
            "netguard-interface-language", "window.localStorage",
            "document.documentElement.lang",
            "document.documentElement.dir",
            "MutationObserver", "NodeFilter.SHOW_TEXT",
            ".mono", ".ng-table-device-text strong",
            ".ng-network-info strong", ".ng-device-dialog__identity",
            '"Review unknown devices"', '"Unknown"',
            '"New unknown MACs require administrator verification before approval."',
        ):
            with self.subTest(key=key):
                self.assertIn(key, js)
        for selector in ('.ng-lang-switch {', 'html[dir="rtl"] .sidebar',
                         'html[dir="rtl"] .ng-table th',
                         'html[dir="rtl"] .mono',
                         'html[dir="rtl"] input[name="gateway"]'):
            self.assertIn(selector, css)

    def test_security_event_images_mean_different_things(self):
        path = ROOT / "netguard" / "web" / "static" / "img" / "icons.svg"
        root = ET.fromstring(path.read_text(encoding="utf-8"))
        icons = [element.get("id") for element in root.iter()
                 if element.tag.endswith("symbol")]
        self.assertEqual(len(icons), len(set(icons)))
        for icon in ("device-unknown", "device-approved", "trust-revoked",
                     "notice-error", "notice-success", "notice-warning",
                     "empty-alerts"):
            self.assertIn(icon, icons)
        alerts = (TEMPLATES / "partials" / "alerts_popup.html").read_text(encoding="utf-8")
        wrapper = (TEMPLATES / "alerts.html").read_text(encoding="utf-8")
        self.assertIn("include 'partials/alerts_popup.html'", wrapper)
        self.assertNotIn("ng-event-row", wrapper)
        recent = (TEMPLATES / "partials" / "recent_events.html").read_text(
            encoding="utf-8"
        )
        for page in (alerts, recent):
            for icon in ("device-unknown", "device-approved", "trust-revoked",
                         "empty-alerts"):
                self.assertIn(icon, page)
        shell = (TEMPLATES / "base.html").read_text(encoding="utf-8")
        for icon in ("notice-success", "notice-error", "notice-warning"):
            self.assertIn(icon, shell)

    def test_real_scan_stage_visualization_and_guided_routes(self):
        dashboard = (TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        networks = (TEMPLATES / "settings.html").read_text(encoding="utf-8")
        lab = (TEMPLATES / "lab.html").read_text(encoding="utf-8")
        shell = (TEMPLATES / "base.html").read_text(encoding="utf-8")
        ux = (ROOT / "netguard" / "web" / "static" / "js" / "ux-live.js").read_text(
            encoding="utf-8"
        )
        service = (ROOT / "netguard" / "web" / "services.py").read_text(
            encoding="utf-8"
        )
        css = DESIGN.read_text(encoding="utf-8")
        self.assertIn('js/ux-live.js', shell)
        for marker in ('ng-live-scene', 'id="live-scan-track"',
                       'data-scan-stage="adapter"', 'data-scan-stage="discovery"',
                       'data-scan-stage="saving"', 'id="ng-scan-bars"',
                       'id="dashboard-events"', 'id="monitor-state"'):
            self.assertIn(marker, dashboard)
        for marker in ('id="network-readiness"', 'ng-preflight-details',
                       'ng-setup-more', 'ng-danger-accordion',
                       'id="profile-interface"'):
            self.assertIn(marker, networks)
        for marker in ('Physical acceptance checklist', 'data-lab-step',
                       'data-lab-wizard hidden', 'data-lab-picker',
                       'data-lab-list', 'No simulated evidence.'):
            self.assertIn(marker, lab)
        for marker in ('window.NetGuardUx', 'updateLive', 'updateChart',
                       '/api/scan-activity', 'data-lab-previous',
                       'data-lab-next', 'data-scan-stage'):
            self.assertIn(marker, ux)
        for marker in ('"scan_phase": self._scan_phase',
                       '"adapter"', '"discovery"', '"saving"', '"complete"',
                       '"error"'):
            self.assertIn(marker, service)
        self.assertIn('ng-live-track[data-running="true"]', css)
        self.assertIn('@media(prefers-reduced-motion:reduce)', css)
        self.assertNotIn('data-fake-online', dashboard)
        self.assertNotIn('id="dashboard-scans"', dashboard)
        self.assertNotIn('ng-setup-journey', networks)
        self.assertNotIn('ng-monitor-accordion', networks)
        self.assertNotIn('data-adapter-select', networks)
        self.assertNotIn('ng-lab-quick-facts', lab)
        self.assertNotIn('ng-lab-simple__grid', lab)
        self.assertIn('adapterSelect?.addEventListener("change"', (
            ROOT / "netguard" / "web" / "static" / "js" / "app.js"
        ).read_text(encoding="utf-8"))

    def test_fresh_acceptance_test_is_isolated_and_scan_notice_is_not_duplicated(self):
        runner = (ROOT / "scripts" / "start-acceptance-test.bat").read_text(
            encoding="utf-8"
        )
        app = (ROOT / "netguard" / "web" / "static" / "js" / "app.js").read_text(
            encoding="utf-8"
        )
        self.assertIn(r"NETGUARD_DATA_DIR=%CD%\results\acceptance-workspace", runner)
        self.assertIn("--port 8766 --interval 10", runner)
        self.assertIn("create-admin --username admin", runner)
        self.assertIn("if not exist", runner)
        self.assertNotIn("rmdir", runner.lower())
        self.assertNotIn("del /", runner.lower())
        self.assertIn('if (!document.getElementById("live-scan-track")) {', app)
        self.assertIn("showScanNotice(result.started", app)

    def test_canonical_stylesheet_serves_offline_and_login_includes_it(self):
        with tempfile.TemporaryDirectory() as temp:
            app = create_app({
                "TESTING": True,
                "DATA_DIR": Path(temp),
                "SECRET_KEY": "only-for-tests-not-a-production-key-1234",
            })
            client = app.test_client()
            with client.get("/static/css/design-system.css") as stylesheet:
                self.assertEqual(stylesheet.status_code, 200)
                self.assertIn(b"--ng-accent: #385033", stylesheet.data)
                self.assertIn("text/css", stylesheet.content_type)
            login = client.get("/login")
            self.assertEqual(login.status_code, 200)
            self.assertIn(b"design-system.css", login.data)
            self.assertIn(b"Welcome back", login.data)


if __name__ == "__main__":
    unittest.main()
