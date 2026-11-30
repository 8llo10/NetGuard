"""Event-specific local notifications and privacy-conscious email delivery."""
from __future__ import annotations

import os
import smtplib
import ssl
import json
import re
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from .security_events import EVENT_LABELS


def email_config():
    host = os.getenv("NETGUARD_SMTP_HOST", "").strip()
    recipient = os.getenv("NETGUARD_ALERT_EMAIL", "").strip()
    sender = os.getenv("NETGUARD_SMTP_FROM", "").strip()
    if not (host and recipient and sender):
        return None
    if any(c in recipient + sender + host for c in "\r\n"):
        return None
    return host, sender, recipient


def telegram_config():
    token = os.getenv("NETGUARD_TELEGRAM_TOKEN", "").strip()
    chat = os.getenv("NETGUARD_TELEGRAM_CHAT_ID", "").strip()
    # Only a private chat ID; group and broadcast destinations are excluded.
    if re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{20,}", token) and re.fullmatch(r"[1-9][0-9]{0,19}", chat):
        return token, chat
    return None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DeliveryRateLimited(RuntimeError):
    def __init__(self, seconds):
        super().__init__("Mobile notification rate limited")
        self.seconds = max(5, min(3600, seconds))


def send_telegram(event):
    config = telegram_config()
    if not config:
        raise RuntimeError("Mobile notification is not configured")
    token, chat = config
    title, body = notification_content(event, include_identifiers=False)
    request = Request("https://api.telegram.org/bot" + token + "/sendMessage",
        data=json.dumps({"chat_id": chat, "text": title + "\n" + body,
                         "protect_content": True, "allow_paid_broadcast": False}).encode(),
        headers={"Content-Type":"application/json"}, method="POST")
    try:
        with build_opener(NoRedirect()).open(request, timeout=10) as response:
            result = json.loads(response.read(65536))
            if result.get("ok") is not True:
                raise RuntimeError("Mobile notification rejected")
    except HTTPError as exc:
        if exc.code == 429:
            try:
                delay = int(json.loads(exc.read(65536)).get("parameters", {}).get("retry_after", 60))
            except (ValueError, TypeError):
                delay = 60
            raise DeliveryRateLimited(delay) from None
        raise RuntimeError("Mobile notification rejected") from None
    except (URLError, OSError, ValueError) as exc:
        # Never log a URL containing the private bot credential.
        raise RuntimeError("Mobile notification delivery uncertain") from None


def notification_content(event, *, include_identifiers=True):
    """Render the actual event; never infer a connection from an observation."""
    kind = event["event_type"]
    if kind == "TEST":
        return "NetGuard | Notification test", "Notification test only. No security event occurred."
    titles = {
        "NEW_UNKNOWN_DEVICE": "New unapproved device",
        "UNKNOWN_DEVICE_REMINDER": "Unapproved device detected again",
        "MANUALLY_UNTRUSTED": "Device trust revoked",
    }
    titles.update({k:v for k,v in EVENT_LABELS.items() if k not in titles})
    if kind not in titles:
        raise ValueError("Unsupported security event")
    def clean(value, limit):
        return " ".join(str(value or "").split())[:limit]
    title = "NetGuard | " + titles[kind]
    if not include_identifiers:
        return title, "Review the event in NetGuard > Alerts. Event time (UTC): " + event["created_at_utc"]
    network = clean(event.get("profile_name"), 36) or clean(event.get("network"), 32) or "Unavailable"
    ip = clean(event.get("observed_ip"), 39) or "Not observed"
    mac = clean(event.get("mac"), 17) or "Unavailable"
    name = clean(event.get("device_name"), 30) or "Unidentified"
    evidence = clean(event.get("observed_evidence"), 55)
    labels = {"ARP": "ARP reply", "WINDOWS_NEIGHBOR": "Windows neighbor",
              "WINDOWS_HOTSPOT": "Hotspot report", "ROUTER_SNAPSHOT": "Router report"}
    source = ", ".join(labels.get(part, part) for part in evidence.split("+") if part) or "Not recorded"
    try:
        stamp = datetime.fromisoformat(event["created_at_utc"]).astimezone().strftime("%H:%M")
    except (ValueError, TypeError, KeyError):
        stamp = "Unavailable"
    if kind not in {"NEW_UNKNOWN_DEVICE", "UNKNOWN_DEVICE_REMINDER"}:
        return title, (f"Network: {network} | {stamp}\n" + (f"IP: {ip}\n" if event.get("observed_ip") else "") + clean(event.get("details"), 140) + "\nAction: Review Alerts")[:255]
    return title, (f"Network: {network} | {stamp}\n"
                   f"Device: {name}\nIP: {ip} | MAC: {mac}\n"
                   f"Evidence: {source}\nAction: Review Unknown devices")[:255]


def send_email(event):
    config = email_config()
    if not config:
        raise RuntimeError("Email is not configured")
    host, sender, recipient = config
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    title, body = notification_content(event, include_identifiers=False)
    message["Subject"] = title
    message.set_content(body)
    context = ssl.create_default_context()
    with smtplib.SMTP(host, 587, timeout=10) as client:
        client.ehlo()
        client.starttls(context=context)
        client.ehlo()
        username = os.getenv("NETGUARD_SMTP_USER", "")
        if username:
            client.login(username, os.environ["NETGUARD_SMTP_PASSWORD"])
        client.send_message(message)


def native_desktop_enabled():
    return sys.platform.startswith("win") and os.getenv("NETGUARD_DESKTOP_ALERTS", "1") != "0"


# Use the Windows notification area directly, without a browser or online service.
# Pass event details as environment data, never interpolate them into PowerShell.
_NATIVE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$icon = New-Object System.Windows.Forms.NotifyIcon
try {
    $icon.Icon = [System.Drawing.SystemIcons]::Warning
    $icon.Text = 'NetGuard'
    $icon.Visible = $true
    $icon.BalloonTipTitle = $env:NETGUARD_DESKTOP_TITLE
    $icon.BalloonTipText = $env:NETGUARD_DESKTOP_MESSAGE
    $icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning
    $icon.ShowBalloonTip(5000)
    $until = [DateTime]::UtcNow.AddSeconds(6)
    while ([DateTime]::UtcNow -lt $until) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 100
    }
} finally {
    $icon.Visible = $false
    $icon.Dispose()
}
"""


def send_desktop(event):
    if not native_desktop_enabled() or not sys.platform.startswith("win"):
        raise RuntimeError("Windows desktop notifications are unavailable")
    if os.environ.get("SESSIONNAME", "").lower() == "services":
        raise RuntimeError("An interactive Windows session is required")
    title, body = notification_content(event)
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _NATIVE_SCRIPT],
        env=dict(os.environ, NETGUARD_DESKTOP_MESSAGE=body, NETGUARD_DESKTOP_TITLE=title),
        capture_output=True, timeout=20, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0:
        raise RuntimeError("Windows notification request failed")


def dispatch_one(con, send=None, *, channel="email", profile_name=None, network_event=False):
    if channel not in {"email", "desktop", "telegram"}:
        raise ValueError("Unsupported notification channel")
    if send is None:
        send = {"email":send_email,"desktop":send_desktop,"telegram":send_telegram}[channel]

    # Claim one pending event atomically. A failed or interrupted claim is
    # marked uncertain rather than automatically duplicating a notification.
    table = "network_events" if network_event else "alerts"
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    with con:
        con.execute("BEGIN IMMEDIATE")
        if not network_event:
            con.execute(
            f"""UPDATE {table} SET {channel}_status='CANCELLED'
               WHERE {channel}_status IN ('PENDING','RETRY') AND mac IN
               (SELECT mac FROM devices WHERE trust_status='TRUSTED')"""
        )
        con.execute(
            f"""UPDATE {table} SET {channel}_status='UNCERTAIN'
               WHERE {channel}_status='SENDING' AND {channel}_next_utc <= ?""", (stamp,)
        )
        if channel == "telegram":
            # Respect a server-provided pause across both queues for this network.
            deferred = con.execute("""SELECT 1 FROM alerts WHERE telegram_status='RETRY' AND telegram_next_utc>?
                UNION ALL SELECT 1 FROM network_events WHERE telegram_status='RETRY' AND telegram_next_utc>? LIMIT 1""", (stamp,stamp)).fetchone()
            if deferred:
                return False
        query = (f"""SELECT a.*, NULL AS device_name FROM network_events a
                   WHERE a.{channel}_status IN ('PENDING','RETRY')
                   AND (a.{channel}_next_utc IS NULL OR a.{channel}_next_utc <= ?)
                   ORDER BY a.id LIMIT 1""" if network_event else
            f"""SELECT a.*, s.network, o.ip AS observed_ip, o.evidence AS observed_evidence,
                      COALESCE(d.custom_name,d.detected_name) AS device_name
               FROM alerts a JOIN scans s ON s.id=a.scan_id
               JOIN devices d ON d.mac=a.mac
               LEFT JOIN observations o ON o.scan_id=a.scan_id AND o.mac=a.mac
               WHERE a.{channel}_status IN ('PENDING','RETRY')
               AND (a.{channel}_next_utc IS NULL OR a.{channel}_next_utc <= ?)
               ORDER BY a.id LIMIT 1""")
        row = con.execute(query, (stamp,)).fetchone()
        if row is None:
            return False
        event = dict(row)
        event["profile_name"] = profile_name
        attempts = event[f"{channel}_attempts"] + 1
        con.execute(
            f"""UPDATE {table} SET {channel}_status='SENDING',{channel}_attempts=?,{channel}_next_utc=?
               WHERE id=?""",
            (attempts, (now + timedelta(minutes=5)).isoformat(), event["id"]),
        )
    try:
        send(event)
    except DeliveryRateLimited as exc:
        with con:
            con.execute(f"UPDATE {table} SET {channel}_status='RETRY', {channel}_next_utc=? WHERE id=? AND {channel}_status='SENDING'", ((datetime.now(timezone.utc)+timedelta(seconds=exc.seconds)).isoformat(),event["id"]))
    except (OSError, smtplib.SMTPException, subprocess.TimeoutExpired, RuntimeError, KeyError, ValueError):
        # Never retry ambiguous delivery automatically; a new reminder is separate.
        with con:
            con.execute(
                f"UPDATE {table} SET {channel}_status='UNCERTAIN',{channel}_next_utc=NULL WHERE id=? AND {channel}_status='SENDING'",
                (event["id"],),
            )
    else:
        with con:
            con.execute(
                f"""UPDATE {table} SET {channel}_status='SENT',{channel}_sent_utc=?,{channel}_next_utc=NULL
                   WHERE id=? AND {channel}_status='SENDING'""",
                (datetime.now(timezone.utc).isoformat(), event["id"]),
            )
    return True
