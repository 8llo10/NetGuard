"""Administrator email delivery; no secrets or network identifiers in messages."""
from __future__ import annotations

import os
import smtplib
import ssl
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


def dispatch_one(con, send=send_email):
    """Claim one pending event atomically; never repeat accepted deliveries.

    A transport error can be ambiguous, so retry at bounded intervals.
    An interrupted claim is marked uncertain rather than blindly resent.
    """
    now = datetime.now(timezone.utc)
    stamp = now.isoformat()
    with con:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            """UPDATE alerts SET email_status='CANCELLED'
               WHERE email_status IN ('PENDING','RETRY') AND mac IN
               (SELECT mac FROM devices WHERE trust_status='TRUSTED')"""
        )
        con.execute(
            """UPDATE alerts SET email_status='UNCERTAIN'
               WHERE email_status='SENDING' AND email_next_utc <= ?""", (stamp,)
        )
        row = con.execute(
            """SELECT * FROM alerts WHERE email_status IN ('PENDING','RETRY')
               AND (email_next_utc IS NULL OR email_next_utc <= ?)
               ORDER BY id LIMIT 1""", (stamp,)
        ).fetchone()
        if row is None:
            return False
        event = dict(row)
        attempts = event["email_attempts"] + 1
        con.execute(
            """UPDATE alerts SET email_status='SENDING',email_attempts=?,email_next_utc=?
               WHERE id=?""",
            (attempts, (now + timedelta(minutes=5)).isoformat(), event["id"]),
        )
    try:
        send(event)
    except (OSError, smtplib.SMTPException, RuntimeError, KeyError, ValueError):
        # Never retry an ambiguous transmission automatically: SMTP may have
        # accepted it before the connection failed. A new reminder is separate.
        with con:
            con.execute(
                "UPDATE alerts SET email_status='UNCERTAIN',email_next_utc=NULL WHERE id=? AND email_status='SENDING'",
                (event["id"],),
            )
    else:
        with con:
            con.execute(
                """UPDATE alerts SET email_status='SENT',email_sent_utc=?,email_next_utc=NULL
                   WHERE id=? AND email_status='SENDING'""",
                (datetime.now(timezone.utc).isoformat(), event["id"]),
            )
    return True
