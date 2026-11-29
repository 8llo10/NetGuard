"""Administrator email delivery; no secrets or network identifiers in messages."""
from __future__ import annotations

import os
import smtplib
import ssl
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage


def email_config():
    host = os.getenv("NETGUARD_SMTP_HOST", "").strip()
    recipient = os.getenv("NETGUARD_ALERT_EMAIL", "").strip()
    sender = os.getenv("NETGUARD_SMTP_FROM", "").strip()
    if not (host and recipient and sender):
        return None
    if any(c in recipient + sender + host for c in "\r\n"):
        return None
    return host, sender, recipient


def send_email(event):
    config = email_config()
    if not config:
        raise RuntimeError("Email is not configured")
    host, sender, recipient = config
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = "NetGuard: device review required"
    message.set_content(
        "An unapproved device was detected on a monitored network.\n"
        "Open NetGuard and review the Alerts page.\n"
        "Event time (UTC): " + event["created_at_utc"]
    )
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
# Fixed message text prevents interpreting network data as PowerShell code.
_NATIVE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$icon = New-Object System.Windows.Forms.NotifyIcon
try {
    $icon.Icon = [System.Drawing.SystemIcons]::Warning
    $icon.Text = 'NetGuard'
    $icon.Visible = $true
    $icon.BalloonTipTitle = 'NetGuard - Network security'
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
    messages = {
        "TEST": "Notification test. NetGuard is running.",
        "NEW_UNKNOWN_DEVICE": "A new unapproved device was detected. Review NetGuard.",
        "UNKNOWN_DEVICE_REMINDER": "An unapproved device was detected again. Review NetGuard.",
    }
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _NATIVE_SCRIPT],
        env=dict(os.environ, NETGUARD_DESKTOP_MESSAGE=messages[event["event_type"]]),
        capture_output=True, timeout=20, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0:
        raise RuntimeError("Windows notification request failed")


def dispatch_one(con, send=None, *, channel="email"):
    if channel not in {"email", "desktop"}:
        raise ValueError("Unsupported notification channel")
    if send is None:
        send = send_email if channel == "email" else send_desktop

    # Claim one pending event atomically. A failed or interrupted claim is
    # marked uncertain rather than automatically duplicating a notification.
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    with con:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            f""f"UPDATE alerts SET {channel}_status='CANCELLED'
               WHERE {channel}_status IN ('PENDING','RETRY') AND mac IN
               (SELECT mac FROM devices WHERE trust_status='TRUSTED')"""
        )
        con.execute(
            f""f"UPDATE alerts SET {channel}_status='UNCERTAIN'
               WHERE {channel}_status='SENDING' AND {channel}_next_utc <= ?""", (stamp,)
        )
        row = con.execute(
            f"""SELECT * FROM alerts WHERE {channel}_status IN ('PENDING','RETRY')
               AND ({channel}_next_utc IS NULL OR {channel}_next_utc <= ?)
               ORDER BY id LIMIT 1""", (stamp,)
        ).fetchone()
        if row is None:
            return False
        event = dict(row)
        attempts = event[f"{channel}_attempts"] + 1
        con.execute(
            f""f"UPDATE alerts SET {channel}_status='SENDING',{channel}_attempts=?,{channel}_next_utc=?
               WHERE id=?""",
            (attempts, (now + timedelta(minutes=5)).isoformat(), event["id"]),
        )
    try:
        send(event)
    except (OSError, smtplib.SMTPException, subprocess.TimeoutExpired, RuntimeError, KeyError, ValueError):
        # Never retry an ambiguous transmission automatically: SMTP may have
        # accepted it before the connection failed. A new reminder is separate.
        with con:
            con.execute(
                f"UPDATE alerts SET {channel}_status='UNCERTAIN',{channel}_next_utc=NULL WHERE id=? AND {channel}_status='SENDING'",
                (event["id"],),
            )
    else:
        with con:
            con.execute(
                f""f"UPDATE alerts SET {channel}_status='SENT',{channel}_sent_utc=?,{channel}_next_utc=NULL
                   WHERE id=? AND {channel}_status='SENDING'""",
                (datetime.now(timezone.utc).isoformat(), event["id"]),
            )
    return True
