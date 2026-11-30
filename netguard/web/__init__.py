"""NetGuard local-first web application.

Create app without starting any scan threads; the CLI runner owns background
monitoring. This makes tests predictable and avoids duplicate Flask reloaders.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from flask import Flask

from .auth import initialize_auth
from .services import ScanManager


def _secret_key(directory: Path) -> str:
    value = os.environ.get("NETGUARD_SECRET_KEY")
    if value:
        if len(value) < 32:
            raise ValueError("NETGUARD_SECRET_KEY must be at least 32 characters.")
        return value
    path = directory / ".flask-secret"
    if not path.exists():
        try:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(secrets.token_urlsafe(48))
            path.chmod(0o600)
        except FileExistsError:
            pass
    secret = path.read_text(encoding="utf-8").strip()
    if len(secret) < 32:
        raise ValueError("Invalid local session secret. Check the private data directory.")
    return secret


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    data_dir = Path(os.environ.get("NETGUARD_DATA_DIR", "results")).resolve()
    if test_config and test_config.get("DATA_DIR"):
        data_dir = Path(test_config["DATA_DIR"]).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    app.config.update(
        DATA_DIR=data_dir,
        AUTH_DB=data_dir / "web_auth.sqlite3",
        PROFILES_DB=data_dir / "router_profiles.sqlite3",
        SECRET_KEY=_secret_key(data_dir),
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_REFRESH_EACH_REQUEST=False,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("NETGUARD_COOKIE_SECURE", "") == "1",
        PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
        MAX_CONTENT_LENGTH=64 * 1024,
        SCAN_TIMEOUT=3.0,
        SCAN_PASSES=3,
        ALERT_REMINDER_SECONDS=max(300, int(os.getenv('NETGUARD_ALERT_REMINDER_SECONDS', '86400'))),
    )
    if test_config:
        app.config.update(test_config)
    initialize_auth(app.config["AUTH_DB"])
    manager = ScanManager(app)
    app.extensions["netguard_scan"] = manager
    from .routes import register_routes
    register_routes(app)

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; "
            "script-src 'self'; style-src 'self'; "
            "connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
