"""
firewall.py — Auto IP blocking/unblocking using system firewall.

Linux  → iptables commands
Windows → netsh advfirewall commands (blocks outbound from that IP)

Maintains a JSON log of all blocked IPs with timestamps and reasons.
"""

import json
import os
import platform
import subprocess
from datetime import datetime

from config import BLOCKED_IPS_LOG_PATH, FIREWALL_ENABLED
from logger import log_event

# ─── Persistent blocked IP store ──────────────────────────────────────────────
os.makedirs(os.path.dirname(BLOCKED_IPS_LOG_PATH), exist_ok=True)

_blocked: dict[str, dict] = {}   # ip → {timestamp, reason, attack_type}


def _load():
    global _blocked
    if os.path.exists(BLOCKED_IPS_LOG_PATH):
        try:
            with open(BLOCKED_IPS_LOG_PATH) as f:
                _blocked = json.load(f)
        except Exception:
            _blocked = {}


def _save():
    with open(BLOCKED_IPS_LOG_PATH, "w") as f:
        json.dump(_blocked, f, indent=2)


# Load on module import
_load()


# ─── OS helpers ───────────────────────────────────────────────────────────────

def _is_linux() -> bool:
    return platform.system().lower() == "linux"


def _run(cmd: list[str]) -> tuple[bool, str]:
    """Run a shell command. Returns (success, output)."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10
        )
        ok = result.returncode == 0
        out = result.stdout + result.stderr
        return ok, out
    except Exception as e:
        return False, str(e)


# ─── Public API ───────────────────────────────────────────────────────────────

def block_ip(ip: str, attack_type: str = "Unknown", reason: str = "") -> dict:
    """
    Block an IP address.
    Returns a status dict.
    """
    if ip in _blocked:
        return {"status": "already_blocked", "ip": ip, **_blocked[ip]}

    success = True
    message = "Blocked (firewall disabled in config)"

    if FIREWALL_ENABLED:
        if _is_linux():
            ok, out = _run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
            success = ok
            message = out.strip() or "iptables rule added"
        else:
            # Windows — block inbound from IP
            rule_name = f"NetGuard_Block_{ip.replace('.', '_')}"
            ok, out = _run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
                "enable=yes",
            ])
            success = ok
            message = out.strip() or "netsh rule added"

    entry = {
        "timestamp":   datetime.utcnow().isoformat() + "Z",
        "attack_type": attack_type,
        "reason":      reason or f"Auto-blocked: {attack_type}",
        "firewall_ok": success,
        "message":     message,
    }

    _blocked[ip] = entry
    _save()
    log_event(f"IP BLOCKED: {ip} | {attack_type} | FW={success}", "WARNING", {"ip": ip})
    return {"status": "blocked", "ip": ip, **entry}


def unblock_ip(ip: str) -> dict:
    """Unblock a previously blocked IP."""
    if ip not in _blocked:
        return {"status": "not_blocked", "ip": ip}

    success = True
    message = "Unblocked (firewall disabled in config)"

    if FIREWALL_ENABLED:
        if _is_linux():
            ok, out = _run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
            success = ok
            message = out.strip() or "iptables rule removed"
        else:
            rule_name = f"NetGuard_Block_{ip.replace('.', '_')}"
            ok, out = _run([
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={rule_name}",
                f"remoteip={ip}",
            ])
            success = ok
            message = out.strip() or "netsh rule removed"

    del _blocked[ip]
    _save()
    log_event(f"IP UNBLOCKED: {ip} | FW={success}", "INFO", {"ip": ip})
    return {"status": "unblocked", "ip": ip, "firewall_ok": success, "message": message}


def get_blocked_ips() -> list[dict]:
    """Return list of all currently blocked IPs."""
    return [{"ip": k, **v} for k, v in _blocked.items()]


def is_blocked(ip: str) -> bool:
    return ip in _blocked
