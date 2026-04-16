"""
alert_system.py — Sends email alerts (SMTP) when attacks are detected.

Usage:
    from alert_system import send_alert
    send_alert(src_ip="1.2.3.4", attack_type="DDoS", severity="HIGH")
"""

import smtplib
import threading
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from config import (
    SMTP_ENABLED, SMTP_HOST, SMTP_PORT,
    SMTP_USER, SMTP_PASSWORD, ALERT_RECEIVER,
)
from logger import log_event


# ─── Email body template ──────────────────────────────────────────────────────

def _build_email_body(src_ip: str, attack_type: str, severity: str,
                      details: dict) -> str:
    """Returns a formatted HTML email body."""
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    rows = "".join(
        f"<tr><td style='padding:4px 8px;'>{k}</td>"
        f"<td style='padding:4px 8px;'>{v}</td></tr>"
        for k, v in details.items()
    )
    severity_color = {"LOW": "#f0ad4e", "MEDIUM": "#d9534f", "HIGH": "#ff0000"}.get(
        severity.upper(), "#aaa"
    )
    return f"""
    <html><body style="font-family:Arial,sans-serif;background:#0d1117;color:#c9d1d9;padding:20px;">
      <div style="max-width:600px;margin:auto;border:1px solid #30363d;border-radius:8px;overflow:hidden;">
        <div style="background:#161b22;padding:20px;">
          <h2 style="margin:0;color:#58a6ff;">⚠ Attack Detection — Attack Detected</h2>
        </div>
        <div style="padding:20px;">
          <p style="font-size:16px;">
            <strong>Severity:</strong>
            <span style="color:{severity_color};font-weight:bold;">{severity.upper()}</span>
          </p>
          <table style="width:100%;border-collapse:collapse;border:1px solid #30363d;">
            <tr style="background:#21262d;">
              <th style="padding:8px;text-align:left;">Field</th>
              <th style="padding:8px;text-align:left;">Value</th>
            </tr>
            <tr><td style="padding:4px 8px;">Source IP</td><td style="padding:4px 8px;color:#ff7b72;">{src_ip}</td></tr>
            <tr><td style="padding:4px 8px;">Attack Type</td><td style="padding:4px 8px;">{attack_type}</td></tr>
            <tr><td style="padding:4px 8px;">Timestamp</td><td style="padding:4px 8px;">{ts}</td></tr>
            {rows}
          </table>
          <p style="margin-top:20px;font-size:12px;color:#8b949e;">
            This is an automated alert from the Real-time Network Attack Detection System.
            Please investigate immediately.
          </p>
        </div>
      </div>
    </body></html>
    """


def _send_email(src_ip: str, attack_type: str, severity: str, details: dict):
    """Internal (runs in a thread)."""
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[Attack ALERT] {severity} Alert — {attack_type} from {src_ip}"
        msg["From"]    = SMTP_USER
        msg["To"]      = ALERT_RECEIVER

        html_body = _build_email_body(src_ip, attack_type, severity, details)
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.ehlo()
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.sendmail(SMTP_USER, ALERT_RECEIVER, msg.as_string())

        log_event(f"Email alert sent to {ALERT_RECEIVER} for attack from {src_ip}", "INFO")
    except Exception as e:
        log_event(f"Email alert FAILED: {e}", "ERROR")


def send_alert(src_ip: str, attack_type: str, severity: str = "MEDIUM",
               details: dict = None):
    """
    Send an email alert in a background thread (non-blocking).
    Only sends if SMTP_ENABLED = True in config.
    """
    if not SMTP_ENABLED:
        log_event("Email alerts disabled (SMTP_ENABLED=False)", "DEBUG")
        return

    thread = threading.Thread(
        target=_send_email,
        args=(src_ip, attack_type, severity, details or {}),
        daemon=True,
    )
    thread.start()
    log_event(f"Alert queued for {src_ip} | {attack_type} | {severity}", "INFO")
