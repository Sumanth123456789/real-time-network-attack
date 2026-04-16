"""
config.py — Central configuration for the AI Network Attack Detection System.
Edit these values before running the application.
"""

import os

# ─── Flask ────────────────────────────────────────────────────────────────────
FLASK_HOST = "0.0.0.0"
FLASK_PORT = 5000
FLASK_DEBUG = True
SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production-!@#$")

# ─── Email Alerts (SMTP) ──────────────────────────────────────────────────────
SMTP_ENABLED   = True                       # Set False to disable email alerts
SMTP_HOST      = "smtp.gmail.com"
SMTP_PORT      = 587
SMTP_USER      = os.getenv("SMTP_USER", "your_email@gmail.com")
SMTP_PASSWORD  = os.getenv("SMTP_PASSWORD", "your_app_password")
ALERT_RECEIVER = os.getenv("ALERT_RECEIVER", "admin@example.com")

# ─── AI Model ─────────────────────────────────────────────────────────────────
MODEL_PATH     = os.path.join(os.path.dirname(__file__), "model", "rf_model.pkl")
SCALER_PATH    = os.path.join(os.path.dirname(__file__), "model", "scaler.pkl")
ENCODER_PATH   = os.path.join(os.path.dirname(__file__), "model", "label_encoder.pkl")

# ─── Packet Capture ───────────────────────────────────────────────────────────
# Set to None to auto-detect, or specify e.g. "eth0" / "Wi-Fi"
CAPTURE_INTERFACE = None
CAPTURE_FILTER    = "ip"      # BPF filter for Scapy

# ─── Firewall ─────────────────────────────────────────────────────────────────
# On Linux: uses iptables; on Windows: uses netsh (advisory only)
FIREWALL_ENABLED      = True
BLOCKED_IPS_LOG_PATH  = os.path.join(os.path.dirname(__file__), "logs", "blocked_ips.json")

# ─── Logging ──────────────────────────────────────────────────────────────────
LOG_PATH            = os.path.join(os.path.dirname(__file__), "logs", "events.log")
ATTACK_LOG_PATH     = os.path.join(os.path.dirname(__file__), "logs", "attacks.json")

# ─── Attack Severity Thresholds ───────────────────────────────────────────────
SEVERITY_THRESHOLDS = {
    "low":    1,    # 1+ attacks in window  → LOW
    "medium": 8,    # Increased from 5
    "high":   20,   # Increased from 15
}
SEVERITY_WINDOW_SECONDS = 60   # rolling window for severity calculation
