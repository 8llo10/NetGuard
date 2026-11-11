"""Local administrator authentication with werkzeug password hashing."""
from __future__ import annotations

import secrets
from contextlib import closing
import sqlite3
import threading
import time
from functools import wraps
from pathlib import Path

from flask import current_app, g, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


def initialize_auth(path: str | Path) -> None:
    db = Path(path)
    db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(db))) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
            )
        """)
        con.commit()


def auth_connection():
    con = sqlite3.connect(str(current_app.config["AUTH_DB"]))
    con.row_factory = sqlite3.Row
    return con


def create_admin(path: str | Path, username: str, password: str) -> None:
    name = username.strip()
    if len(name) < 3 or len(name) > 64 or not all(ch.isalnum() or ch in "_.-" for ch in name):
        raise ValueError("Username must contain 3–64 letters, digits, underscores, dots or dashes.")
    if len(password) < 12:
        raise ValueError("Admin password must be at least 12 characters.")
    initialize_auth(path)
    hashed = generate_password_hash(password, method="scrypt")
    with closing(sqlite3.connect(str(path))) as con:
        if con.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
            con.execute("UPDATE users SET password_hash=? WHERE username=?", (hashed, name))
        else:
            con.execute("INSERT INTO users(username,password_hash) VALUES (?,?)", (name, hashed))
        con.commit()


def lookup_user(user_id):
    if not isinstance(user_id, int):
        return None
    with closing(auth_connection()) as con:
        return con.execute("SELECT id,username FROM users WHERE id=?", (user_id,)).fetchone()


def verify_user(username: str, password: str):
    with closing(auth_connection()) as con:
        record = con.execute(
            "SELECT id,username,password_hash FROM users WHERE username=?", (username,)
        ).fetchone()
    if record and check_password_hash(record["password_hash"], password):
        return record
    # Avoid exposing whether a username exists; don't use a default password.
    return None


def csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def csrf_valid(value: str | None) -> bool:
    expected = session.get("_csrf")
    return bool(value and expected and secrets.compare_digest(value, expected))


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


class LoginLimiter:
    """Local-process brute-force throttle for the on-premises single-instance MVP."""
    def __init__(self):
        self.attempts: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    def blocked(self, address: str) -> bool:
        with self.lock:
            now = time.monotonic()
            recent = [t for t in self.attempts.get(address, []) if now - t < 300]
            self.attempts[address] = recent
            return len(recent) >= 6

    def fail(self, address: str):
        with self.lock:
            self.attempts.setdefault(address, []).append(time.monotonic())

    def clear(self, address: str):
        with self.lock:
            self.attempts.pop(address, None)
