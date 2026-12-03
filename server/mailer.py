"""Sends the email-confirmation link.

If SMTP_HOST is configured the link is emailed. Otherwise the link is logged
and returned to the caller (the dashboard then confirms the account by itself),
so the whole flow can be tried on one laptop without a mail server.
"""
from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

from flask import current_app


def smtp_configured() -> bool:
    """True when a mail server is configured (SMTP_HOST is set)."""
    return bool(os.environ.get("SMTP_HOST"))


def send_confirmation(to_address: str, link: str) -> bool:
    """Return True if an email was sent, False when there is no mail server."""
    if current_app.config.get("DEMO_MODE"):
        # The one-command demo never sends real email (even if SMTP_HOST happens
        # to be set on this PC): it confirms its own account through the link.
        return False
    if not smtp_configured():
        current_app.logger.warning("No SMTP_HOST: confirmation link for %s: %s", to_address, link)
        return False
    msg = EmailMessage()
    msg["Subject"] = "Confirm your API Security Scanner account"
    msg["From"] = os.environ.get("MAIL_FROM", "no-reply@localhost")
    msg["To"] = to_address
    msg.set_content(f"Open this link to confirm your account:\n\n{link}\n")
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", "587")), timeout=10) as smtp:
        smtp.starttls()   # encrypt the connection before sending the password
        if os.environ.get("SMTP_USER"):
            smtp.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
        smtp.send_message(msg)
    return True
