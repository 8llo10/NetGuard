"""NetGuard Cloud — real multi-account dashboard + authenticated LAN agent ingress.

Cloud receives observed ARP evidence over TLS from an agent running inside
the *authorized* customer LAN. It does not sniff networks from Vercel.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import secrets
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from flask import Flask, Response, jsonify, request, session, send_file

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "")
if len(app.secret_key) < 40:
    raise RuntimeError("FLASK_SECRET_KEY is not configured securely")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=180000,
)
HOME = Path(__file__).resolve().parent
MAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
LOCAL_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def connect():
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(url, row_factory=dict_row, connect_timeout=8)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def public_date(value):
    return value.isoformat() if isinstance(value, datetime) else value


def as_json(row):
    return {k: public_date(str(v) if isinstance(v, ipaddress.IPv4Address) else v) for k, v in row.items()}


def get_account():
    account_id = session.get("account_id")
    return account_id if isinstance(account_id, str) and re.fullmatch(r"[0-9a-f-]{36}", account_id) else None


def require_account():
    uid = get_account()
    if not uid:
        return None, (jsonify(error="يرجى تسجيل الدخول أولاً"), 401)
    return uid, None


def error(message, status=400):
    return jsonify(error=message), status


def input_json():
    obj = request.get_json(silent=True)
    return obj if isinstance(obj, dict) else {}


def safe_net(value):
    try:
        network = ipaddress.IPv4Network(value, strict=True)
        if network.prefixlen < 24 or not any(network.subnet_of(n) for n in LOCAL_NETS):
            raise ValueError()
        return network
    except (ValueError, TypeError):
        raise ValueError("Only authorized RFC1918 IPv4 networks up to /24 are supported")


def own_agent(db, account_id, agent_id):
    return db.execute("SELECT * FROM agents WHERE id=%s AND account_id=%s", (agent_id, account_id)).fetchone()


def create_agent(db, account_id):
    token = "ng_" + secrets.token_urlsafe(32)
    row = db.execute(
        "INSERT INTO agents(account_id,name,token_hash) VALUES(%s,%s,%s) RETURNING id",
        (account_id, "Main LAN", digest(token)),
    ).fetchone()
    return str(row["id"]), token


@app.before_request
def guard():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not request.path.startswith("/api/agent/"):
        # The browser's custom header + exact same-origin check block cross-site writes.
        origin = request.headers.get("Origin", "")
        expected = request.host_url.rstrip("/")
        if origin != expected:
            return error("طلب من مصدر غير مصرح به", 403)
        if request.headers.get("X-NetGuard-Request") != "1":
            return error("Missing request authorization header", 403)


@app.after_request
def headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(),microphone=(),geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    return response


@app.get("/")
def index():
    return send_file(HOME / "index.html")


@app.get("/preview.html")
def old_preview():
    path = HOME / "preview.html"
    return send_file(path) if path.exists() else ("Not available", 404)


@app.get("/health")
def health():
    try:
        with connect() as db:
            row = db.execute("SELECT count(*) AS total FROM information_schema.tables WHERE table_schema='public' AND table_name='accounts'").fetchone()
        return jsonify(service="netguard-cloud", database="connected" if row["total"] == 1 else "uninitialized")
    except Exception:
        app.logger.exception("Database health check failed")
        return jsonify(service="netguard-cloud", database="unavailable"), 503


@app.post("/api/signup")
def signup():
    from werkzeug.security import generate_password_hash
    data = input_json()
    company = str(data.get("company", "")).strip()[:130]
    email = str(data.get("email", "")).strip().lower()[:150]
    password = data.get("password", "")
    if not 2 <= len(company) <= 120 or not MAIL_RE.fullmatch(email) or not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        return error("أدخلي اسم المؤسسة والبريد وكلمة مرور لا تقل عن 12 حرفًا")
    # Restrict casual signup spam without collecting unnecessary real IP addresses.
    agent_key = None
    try:
        with connect() as db:
            with db.transaction():
                existing = db.execute("SELECT 1 FROM accounts WHERE email=%s", (email,)).fetchone()
                if existing:
                    return error("البريد مسجل؛ استخدمي تسجيل الدخول", 409)
                rec = db.execute(
                    "INSERT INTO accounts(company_name,email,password_hash) VALUES(%s,%s,%s) RETURNING id",
                    (company, email, generate_password_hash(password, method="scrypt")),
                ).fetchone()
                uid = str(rec["id"])
                _, agent_key = create_agent(db, uid)
            session.clear()
            session["account_id"] = uid
            session.permanent = True
        return jsonify(ok=True, agent_key=agent_key, company=company)
    except psycopg.errors.UniqueViolation:
        return error("البريد مسجل مسبقًا", 409)


@app.post("/api/login")
def login():
    from werkzeug.security import check_password_hash
    data = input_json()
    email = str(data.get("email", "")).lower().strip()[:150]
    password = data.get("password", "")
    if not isinstance(password, str) or len(password) > 128 or not MAIL_RE.fullmatch(email):
        return error("معلومات الدخول غير صحيحة", 401)
    ip = str(request.remote_addr or "")[:60]
    with connect() as db:
        recent = db.execute(
            "SELECT count(*) AS n FROM login_attempts WHERE email=%s AND ip=%s AND attempted_at>now()-interval '15 minutes'",
            (email, ip),
        ).fetchone()["n"]
        if recent >= 8:
            return error("محاولات كثيرة، أعيدي المحاولة لاحقًا", 429)
        row = db.execute("SELECT * FROM accounts WHERE email=%s", (email,)).fetchone()
        authenticated = bool(row and check_password_hash(row["password_hash"], password))
        if not authenticated:
            db.execute("INSERT INTO login_attempts(email,ip) VALUES(%s,%s)", (email, ip))
            db.commit()
            return error("معلومات الدخول غير صحيحة", 401)
        db.execute("DELETE FROM login_attempts WHERE email=%s AND ip=%s", (email, ip))
        db.commit()
    session.clear()
    session["account_id"] = str(row["id"])
    session.permanent = True
    return jsonify(ok=True, company=row["company_name"])


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
def me():
    uid, issue = require_account()
    if issue:
        return issue
    with connect() as db:
        row = db.execute("SELECT id,email,company_name,created_at FROM accounts WHERE id=%s", (uid,)).fetchone()
        if not row:
            session.clear()
            return error("Account unavailable", 401)
    return jsonify(account=as_json(row))


@app.get("/api/dashboard")
def dashboard():
    uid, issue = require_account()
    if issue:
        return issue
    with connect() as db:
        company = db.execute("SELECT company_name,email FROM accounts WHERE id=%s", (uid,)).fetchone()
        agents = db.execute("SELECT id,name,last_heartbeat,last_network,last_status,last_error FROM agents WHERE account_id=%s ORDER BY created_at", (uid,)).fetchall()
        devices = db.execute(
            """SELECT d.id,d.agent_id,d.mac,d.ip::text AS ip,d.device_name,d.name_source,d.manufacturer,
                  d.trusted,d.first_seen,d.last_seen,d.last_scan_id,a.name AS agent_name
               FROM devices d JOIN agents a ON a.id=d.agent_id
               WHERE d.account_id=%s ORDER BY d.last_seen DESC LIMIT 400""", (uid,)
        ).fetchall()
        scans = db.execute(
            """SELECT id,agent_id,network::text AS network,observed_count,scanned_at,source
               FROM scans WHERE account_id=%s ORDER BY id DESC LIMIT 100""", (uid,)
        ).fetchall()
        profiles = db.execute(
            """SELECT name,vendor,model,gateway::text AS gateway,network::text AS network,
                  created_at FROM network_profiles WHERE account_id=%s AND active=true
               ORDER BY created_at LIMIT 1""", (uid,)
        ).fetchall()
        alerts = db.execute(
            """SELECT id,agent_id,mac,event_type,created_at,details
               FROM alerts WHERE account_id=%s ORDER BY id DESC LIMIT 100""", (uid,)
        ).fetchall()
    recent_scan_for_agent = {}
    for scan in scans:
        aid = str(scan["agent_id"])
        if aid not in recent_scan_for_agent:
            recent_scan_for_agent[aid] = scan["id"]
    for dev in devices:
        dev["seen_latest_scan"] = dev["last_scan_id"] == recent_scan_for_agent.get(str(dev["agent_id"]))
    return jsonify(
        company=company["company_name"] if company else None,
        agents=[as_json(a) for a in agents],
        network=as_json(profiles[0]) if profiles else None,
        devices=[as_json(d) for d in devices],
        alerts=[as_json(a) for a in alerts],
        scans=[as_json(s) for s in scans],
        coverage="ARP_PARTIAL",
    )


@app.post("/api/network/save")
def save_network():
    """Save an authorized local network; router fields are descriptive metadata."""
    uid, issue = require_account()
    if issue:
        return issue
    data = input_json()
    if data.get("authorized") is not True:
        return error("يجب تأكيد صلاحية فحص هذه الشبكة")
    name = str(data.get("name", "")).strip()
    vendor = str(data.get("vendor", "Unknown")).strip() or "Unknown"
    model = str(data.get("model", "")).strip()
    gateway_input = str(data.get("gateway", "")).strip()
    if not 2 <= len(name) <= 100 or len(vendor) > 80 or len(model) > 100:
        return error("تحققي من اسم الشبكة ونوع الراوتر")
    raw_network = str(data.get("network") or "").strip()
    try:
        # Normalize an accidentally pasted host address such as
        # 192.168.68.116/24 into the canonical 192.168.68.0/24.
        normalized = str(ipaddress.IPv4Network(raw_network, strict=False))
        network = safe_net(normalized)
    except (ValueError, TypeError):
        return error(
            "نطاق الشبكة غير صحيح. إذا كان عنوان جهازك 192.168.68.116 "
            "وقناع الشبكة 255.255.255.0، فاكتبي 192.168.68.0/24."
        )
    try:
        gateway = ipaddress.IPv4Address(gateway_input)
    except (ValueError, TypeError):
        return error("عنوان الراوتر غير صحيح. أدخلي عنوان Default Gateway من ipconfig.")
    if gateway not in network or gateway in (network.network_address, network.broadcast_address):
        return error(
            f"عنوان الراوتر {gateway} لا يقع ضمن النطاق {network}. "
            "تأكدي أن الرقم الثالث متطابق في العنوان والنطاق، "
            "مثلاً 192.168.68.1 مع 192.168.68.0/24."
        )
    with connect() as db:
        with db.transaction():
            agent = db.execute(
                "SELECT id FROM agents WHERE account_id=%s ORDER BY created_at LIMIT 1",
                (uid,),
            ).fetchone()
            if not agent:
                return error("لم يتم تهيئة مساحة المراقبة", 409)
            current = db.execute(
                "SELECT id FROM network_profiles WHERE agent_id=%s AND active=true FOR UPDATE",
                (agent["id"],),
            ).fetchone()
            if current:
                db.execute(
                    """UPDATE network_profiles SET name=%s,vendor=%s,model=%s,
                    gateway=%s,network=%s WHERE id=%s AND account_id=%s""",
                    (name, vendor, model, str(gateway), str(network), current["id"], uid),
                )
            else:
                db.execute(
                    """INSERT INTO network_profiles(account_id,agent_id,name,vendor,model,gateway,network,active)
                    VALUES(%s,%s,%s,%s,%s,%s,%s,true)""",
                    (uid, agent["id"], name, vendor, model, str(gateway), str(network)),
                )
    return jsonify(ok=True)


@app.get("/api/agent/config")
def agent_config():
    agent = agent_identity()
    if not agent:
        return error("Invalid agent key", 401)
    with connect() as db:
        row = db.execute(
            """SELECT name,network::text AS network,gateway::text AS gateway
               FROM network_profiles WHERE agent_id=%s AND active=true LIMIT 1""",
            (agent["id"],),
        ).fetchone()
    return jsonify(network=row or None)


@app.post("/api/device/trust")
def trust():
    uid, issue = require_account()
    if issue:
        return issue
    data = input_json()
    device_id = data.get("id")
    trusted = data.get("trusted")
    label = data.get("name")
    if not isinstance(device_id, int) or type(trusted) is not bool:
        return error("Invalid device update")
    if label is not None and (not isinstance(label, str) or len(label) > 100):
        return error("Invalid device name")
    with connect() as db:
        row = db.execute(
            "UPDATE devices SET trusted=%s,device_name=COALESCE(%s,device_name),name_source=CASE WHEN %s IS NOT NULL THEN 'admin' ELSE name_source END WHERE id=%s AND account_id=%s RETURNING id",
            (trusted, label.strip() or None if isinstance(label, str) else None, label if isinstance(label, str) and label.strip() else None, device_id, uid),
        ).fetchone()
        db.commit()
    return jsonify(ok=True) if row else error("Device not found", 404)


@app.post("/api/agent/rotate")
def rotate():
    uid, issue = require_account()
    if issue:
        return issue
    token = "ng_" + secrets.token_urlsafe(32)
    with connect() as db:
        rec = db.execute("SELECT id FROM agents WHERE account_id=%s ORDER BY created_at LIMIT 1", (uid,)).fetchone()
        if rec:
            db.execute("UPDATE agents SET token_hash=%s,last_status='pending',last_error=NULL WHERE id=%s", (digest(token),rec["id"]))
        else:
            create_agent(db, uid)
            rec = db.execute("SELECT id FROM agents WHERE account_id=%s ORDER BY created_at LIMIT 1", (uid,)).fetchone()
            db.execute("UPDATE agents SET token_hash=%s WHERE id=%s",(digest(token),rec["id"]))
        db.commit()
    return jsonify(ok=True, agent_key=token, note="Copy this secret now. It will not be displayed again.")


@app.post("/api/scan/request")
def request_cloud_scan():
    uid, issue = require_account()
    if issue:
        return issue
    with connect() as db:
        row = db.execute(
            """SELECT id,last_heartbeat,scan_request_seq,scan_completed_seq,scan_requested_at
               FROM agents WHERE account_id=%s ORDER BY created_at LIMIT 1 FOR UPDATE""",
            (uid,),
        ).fetchone()
        if not row:
            return error("يجب ربط جهاز فحص أولًا", 409)
        last = row["last_heartbeat"]
        if not last or last < datetime.now(timezone.utc) - timedelta(minutes=3):
            return error("جهاز الفحص غير متصل؛ شغّلي NetGuard Cloud Agent أولًا", 409)
        if row["scan_request_seq"] > row["scan_completed_seq"]:
            return error("يوجد طلب فحص قيد التنفيذ", 409)
        if row["scan_requested_at"] and row["scan_requested_at"] > datetime.now(timezone.utc) - timedelta(seconds=20):
            return error("أعيدي المحاولة بعد مرور 20 ثانية", 429)
        result = db.execute(
            """UPDATE agents SET scan_request_seq=scan_request_seq+1,scan_requested_at=now()
               WHERE id=%s RETURNING scan_request_seq""", (row["id"],)
        ).fetchone()
        db.commit()
    return jsonify(ok=True,request_seq=result["scan_request_seq"],message="Scan requested from local agent")


@app.get("/api/agent/commands")
def agent_commands():
    agent = agent_identity()
    if not agent:
        return error("Invalid agent key", 401)
    with connect() as db:
        row = db.execute(
            """SELECT scan_request_seq,scan_completed_seq
               FROM agents WHERE id=%s""", (agent["id"],)
        ).fetchone()
    pending = bool(row and row["scan_request_seq"] > row["scan_completed_seq"])
    return jsonify(scan_requested=pending, request_seq=row["scan_request_seq"] if pending else None)


@app.post("/api/agent/ack")
def agent_acknowledge():
    agent = agent_identity()
    if not agent:
        return error("Invalid agent key", 401)
    data = input_json()
    seq = data.get("request_seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
        return error("Invalid request sequence")
    with connect() as db:
        db.execute(
            """UPDATE agents SET scan_completed_seq=GREATEST(scan_completed_seq,LEAST(%s,scan_request_seq))
               WHERE id=%s""", (seq,agent["id"])
        )
        db.commit()
    return jsonify(ok=True)


@app.post("/api/account/delete")
def account_self_delete():
    """Delete only the caller's own temporary/test workspace with password confirmation."""
    from werkzeug.security import check_password_hash
    uid, issue = require_account()
    if issue:
        return issue
    data = input_json()
    password = data.get("password")
    if data.get("confirm") != "DELETE" or not isinstance(password, str):
        return error("كلمة المرور وتأكيد DELETE مطلوبان")
    with connect() as db:
        rec = db.execute("SELECT password_hash FROM accounts WHERE id=%s", (uid,)).fetchone()
        if not rec or not check_password_hash(rec["password_hash"], password):
            return error("كلمة المرور غير صحيحة", 403)
        db.execute("DELETE FROM accounts WHERE id=%s", (uid,))
        db.commit()
    session.clear()
    return jsonify(ok=True)


def agent_identity():
    raw = request.headers.get("Authorization", "")
    if not raw.startswith("Bearer ng_") or len(raw) > 120:
        return None
    hashed = digest(raw[len("Bearer "):])
    with connect() as db:
        agent = db.execute("SELECT id,account_id FROM agents WHERE token_hash=%s", (hashed,)).fetchone()
    return agent


@app.post("/api/agent/heartbeat")
def heartbeat():
    agent = agent_identity()
    if not agent:
        return error("Invalid agent key", 401)
    data = input_json()
    status = str(data.get("status", "connected"))[:30]
    err = str(data.get("error",""))[:500]
    with connect() as db:
        db.execute("UPDATE agents SET last_heartbeat=now(),last_status=%s,last_error=%s WHERE id=%s",
                   (status, err or None, agent["id"]))
        db.commit()
    return jsonify(ok=True)


@app.post("/api/agent/observations")
def observations():
    agent = agent_identity()
    if not agent:
        return error("Invalid agent key", 401)
    data = input_json()
    try:
        net = safe_net(data.get("network"))
    except ValueError as exc:
        return error(str(exc))
    with connect() as db:
        permitted = db.execute(
            "SELECT network::text AS network FROM network_profiles WHERE agent_id=%s AND active=true LIMIT 1",
            (agent["id"],),
        ).fetchone()
    if permitted and str(net) != permitted["network"]:
        return error("Scan network differs from configured authorized network", 409)
    devs = data.get("devices")
    if not isinstance(devs, list) or len(devs) > 256:
        return error("A scan must contain at most 256 devices")
    unique = {}
    for item in devs:
        if not isinstance(item, dict):
            return error("Malformed observation")
        mac = str(item.get("mac", "")).lower()
        if not MAC_RE.fullmatch(mac):
            return error("Invalid MAC observation")
        try:
            ip = ipaddress.IPv4Address(item.get("ip"))
        except (ValueError,TypeError):
            return error("Invalid IP observation")
        if ip not in net:
            return error("Observed IP is outside authorized network")
        name = item.get("name")
        if name is not None and (not isinstance(name, str) or len(name)>100):
            return error("Invalid reported name")
        unique[mac] = {"ip":str(ip),"name":name.strip() if name else None}
    request_seq = data.get("request_seq")
    if request_seq is not None and (
        type(request_seq) is not int or request_seq <= 0 or request_seq > 2147483647
    ):
        return error("Invalid scan-request sequence")
    with connect() as db:
        with db.transaction():
            scan = db.execute(
                "INSERT INTO scans(account_id,agent_id,network,observed_count) VALUES(%s,%s,%s,%s) RETURNING id",
                (agent["account_id"],agent["id"],str(net),len(unique)),
            ).fetchone()
            sid = scan["id"]
            newcomers = 0
            for mac, rec in unique.items():
                was = db.execute(
                    "SELECT id FROM devices WHERE agent_id=%s AND mac=%s", (agent["id"],mac)
                ).fetchone()
                if was:
                    db.execute("UPDATE devices SET ip=%s,last_seen=now(),last_scan_id=%s WHERE id=%s",
                               (rec["ip"],sid,was["id"]))
                else:
                    row = db.execute(
                        """INSERT INTO devices(account_id,agent_id,mac,ip,device_name,name_source,last_scan_id)
                           VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                        (agent["account_id"],agent["id"],mac,rec["ip"],rec["name"],
                         "agent_report" if rec["name"] else None,sid),
                    ).fetchone()
                    db.execute(
                        """INSERT INTO alerts(account_id,agent_id,device_id,mac,event_type,details)
                           VALUES(%s,%s,%s,%s,'NEW_UNKNOWN_MAC','First seen by authorized local ARP agent')""",
                        (agent["account_id"],agent["id"],row["id"],mac),
                    )
                    newcomers += 1
            db.execute(
                "UPDATE agents SET last_heartbeat=now(),last_status='connected',last_network=%s,last_error=NULL WHERE id=%s",
                (str(net),agent["id"]),
            )
            if request_seq is not None:
                db.execute(
                    """UPDATE agents SET
                    scan_completed_seq=GREATEST(scan_completed_seq,LEAST(%s,scan_request_seq))
                    WHERE id=%s""",
                    (request_seq,agent["id"]),
                )
    return jsonify(ok=True,scan_id=sid,observed=len(unique),new_alerts=newcomers)


if __name__ == "__main__":
    app.run(debug=False)
