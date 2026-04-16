"""
logger.py — Centralised logging for all system events, attacks, and actions.
"""

import json
import logging
import os
from datetime import datetime
from config import LOG_PATH, ATTACK_LOG_PATH

# ─── Ensure log directory exists ─────────────────────────────────────────────
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

# ─── Python standard logger ───────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_PATH),
        logging.StreamHandler()          # also print to console
    ]
)

logger = logging.getLogger("AttackDetection")


# ─── In-memory event store (for API streaming) ────────────────────────────────
_event_log: list[dict] = []       # recent events (capped at 500)
_attack_log: list[dict] = []      # all detected attacks
_MAX_EVENTS = 500


def _load_attack_log():
    """Load persisted attacks from disk on startup."""
    global _attack_log
    if os.path.exists(ATTACK_LOG_PATH):
        try:
            with open(ATTACK_LOG_PATH, "r") as f:
                _attack_log = json.load(f)
        except Exception:
            _attack_log = []


def _save_attack_log():
    """Persist attack log to disk."""
    os.makedirs(os.path.dirname(ATTACK_LOG_PATH), exist_ok=True)
    with open(ATTACK_LOG_PATH, "w") as f:
        json.dump(_attack_log, f, indent=2)


def log_event(message: str, level: str = "INFO", extra: dict = None):
    """Log a general event (console + file + in-memory)."""
    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "level": level,
        "message": message,
        **(extra or {}),
    }
    getattr(logger, level.lower(), logger.info)(message)
    _event_log.append(entry)
    if len(_event_log) > _MAX_EVENTS:
        _event_log.pop(0)
    return entry


def log_attack(src_ip: str, attack_type: str, severity: str, details: dict = None):
    """Record a detected attack."""
    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "src_ip": src_ip,
        "attack_type": attack_type,
        "severity": severity,
        "details": details or {},
    }
    logger.warning(f"ATTACK DETECTED | IP={src_ip} | Type={attack_type} | Severity={severity}")
    _attack_log.append(entry)
    _event_log.append({**entry, "level": "WARNING", "message": f"Attack from {src_ip}: {attack_type}"})
    _save_attack_log()
    return entry


def get_recent_events(limit: int = 100) -> list[dict]:
    return _event_log[-limit:]


def get_attack_log() -> list[dict]:
    return list(_attack_log)


def get_attack_stats() -> dict:
    """Return counts per attack type for charts."""
    stats: dict[str, int] = {}
    for a in _attack_log:
        t = a.get("attack_type", "Unknown")
        stats[t] = stats.get(t, 0) + 1
    return stats


# Load existing attacks on module import
_load_attack_log()
