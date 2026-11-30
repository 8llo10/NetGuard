"""Local administrator authentication with werkzeug password hashing."""
from __future__ import annotations

import secrets
import hashlib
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
        con.execute("""CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        )""")
        con.execute("CREATE INDEX IF NOT EXISTS idx_admin_session_expiry ON admin_sessions(expires_at)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_admin_session_user ON admin_sessions(user_id)")
        con.execute("""CREATE TABLE IF NOT EXISTS admin_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL,
            network_id INTEGER, target TEXT, created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        )""")
        con.commit()


def auth_connection():
    con = sqlite3.connect(str(current_app.config["AUTH_DB"]))
    con.row_factory = sqlite3.Row
    return con


def create_admin(path: str | Path, username: str, password: str) -> None:
    name = username.strip()
    if len(name) < 3 or len(name) > 64 or not all(ch.isalnum() or ch in "_.-" for ch in name):
        raise ValueError("Username must contain 3–64 letters, digits, underscores, dots or dashes.")
    if not 12 <= len(password) <= 256:
        raise ValueError("Admin password must be 12–256 characters.")
    initialize_auth(path)
    hashed = generate_password_hash(password, method="scrypt")
    with closing(sqlite3.connect(str(path))) as con:
        if con.execute("SELECT 1 FROM users WHERE username=?", (name,)).fetchone():
            con.execute("UPDATE users SET password_hash=? WHERE username=?", (hashed, name))
            con.execute("DELETE FROM admin_sessions WHERE user_id=(SELECT id FROM users WHERE username=?)", (name,))
        else:
            con.execute("INSERT INTO users(username,password_hash) VALUES (?,?)", (name, hashed))
        con.commit()


def lookup_user(user_id):
    if not isinstance(user_id, int):
        return None
    with closing(auth_connection()) as con:
        return con.execute("SELECT id,username FROM users WHERE id=?", (user_id,)).fetchone()


def verify_user(username: str, password: str):
    if not 3 <= len(username) <= 64 or not 1 <= len(password) <= 256:
        return None
    with closing(auth_connection()) as con:
        record = con.execute(
            "SELECT id,username,password_hash FROM users WHERE username=?", (username,)
        ).fetchone()
    # Perform a comparable password check even for an unknown username.
    candidate = record["password_hash"] if record else _DUMMY_HASH
    valid = check_password_hash(candidate, password)
    if record and valid:
        return record
    # Avoid exposing whether a username exists; don't use a default password.
    return None


_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32), method="scrypt")


def _session_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def establish_session(user_id):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with closing(auth_connection()) as con, con:
        con.execute("DELETE FROM admin_sessions WHERE expires_at<=?", (now,))
        con.execute("INSERT INTO admin_sessions VALUES (?,?,?)", (_session_digest(token), user_id, now+43200))
    session.clear()
    session["auth_token"] = token
    session.permanent = True


def current_admin():
    token = session.get("auth_token")
    if not isinstance(token, str) or len(token) != 43 or not token.isascii():
        if "user_id" in session or token:
            session.clear()
        return None
    with closing(auth_connection()) as con:
        user = con.execute("""SELECT u.id,u.username FROM users u JOIN admin_sessions s
            ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>?""",
            (_session_digest(token), int(time.time()))).fetchone()
    if user is None:
        session.clear()
    return user


def revoke_session():
    token = session.get("auth_token")
    if isinstance(token,str) and token.isascii():
        with closing(auth_connection()) as con, con:
            con.execute("DELETE FROM admin_sessions WHERE token_hash=?", (_session_digest(token),))
    session.clear()


def audit_action(actor, action, *, network_id=None, target=None):
    """Record administrative actions locally without passwords or session tokens."""
    try:
        with closing(auth_connection()) as con, con:
            con.execute("INSERT INTO admin_audit(actor,action,network_id,target) VALUES (?,?,?,?)",
                        (actor,action,network_id,target))
    except sqlite3.Error:
        current_app.logger.exception("Could not persist administrative audit event: %s", action)


def recent_admin_audit(limit=50):
    with closing(auth_connection()) as con:
        return [dict(row) for row in con.execute("SELECT * FROM admin_audit ORDER BY id DESC LIMIT ?", (limit,))]


def csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def csrf_valid(value: str | None) -> bool:
    expected = session.get("_csrf")
    return bool(isinstance(value, str) and isinstance(expected, str)
                and value.isascii() and expected.isascii()
                and secrets.compare_digest(value, expected))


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
            if recent:
                self.attempts[address] = recent
            else:
                self.attempts.pop(address, None)
            return len(recent) >= 6

    def reserve(self, address: str) -> bool:
        """Atomically reserve one attempt before expensive password hashing."""
        with self.lock:
            now = time.monotonic()
            recent = [t for t in self.attempts.get(address, []) if now-t < 300]
            if len(recent) >= 6:
                return False
            self.attempts[address] = recent + [now]
            return True

    def fail(self, address: str):
        with self.lock:
            now = time.monotonic()
            recent = [t for t in self.attempts.get(address, []) if now-t < 300]
            self.attempts[address] = (recent + [now])[-6:]

    def clear(self, address: str):
        with self.lock:
            self.attempts.pop(address, None)
