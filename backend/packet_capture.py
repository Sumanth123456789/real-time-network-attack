"""
packet_capture.py — Real-time packet capture using Scapy.

Runs in a background thread, extracts features from each packet,
runs the AI predictor, and triggers firewall/alert actions on attacks.
"""

import threading
import time
from datetime import datetime
from collections import deque

from feature_extractor import extract_features
from predictor import predict, get_current_severity
from firewall import block_ip, is_blocked
from alert_system import send_alert
from logger import log_attack, log_event

# ─── Shared live traffic buffer (for dashboard streaming) ─────────────────────
_traffic_buffer: deque = deque(maxlen=200)   # last 200 captured packet events
_capture_running = False
_capture_thread  = None

# Stats counters
_stats = {
    "total_packets": 0,
    "attack_packets": 0,
    "normal_packets": 0,
    "start_time": None,
}


def get_traffic_buffer() -> list:
    return list(_traffic_buffer)


def get_capture_stats() -> dict:
    return dict(_stats)


def is_running() -> bool:
    return _capture_running


# ─── Packet handler ───────────────────────────────────────────────────────────

def _handle_packet(packet):
    """Callback invoked by Scapy for every captured packet."""
    global _stats

    _stats["total_packets"] += 1

    # Extract ML features
    features = extract_features(packet)
    if features is None:
        return

    src_ip = features.get("_src_ip", "0.0.0.0")

    # Run AI prediction
    result = predict(features)
    label      = result["label"]
    is_attack  = result["is_attack"]
    confidence = result["confidence"]

    # Build traffic event for dashboard
    event = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "src_ip":    src_ip,
        "dst_ip":    features.get("_dst_ip", ""),
        "src_port":  features.get("_src_port", 0),
        "dst_port":  features.get("_dst_port", 0),
        "protocol":  features.get("_raw_proto", ""),
        "label":     label,
        "is_attack": is_attack,
        "confidence": confidence,
        "pkt_size":  features.get("src_bytes", 0),
    }
    _traffic_buffer.append(event)

    if is_attack:
        _stats["attack_packets"] += 1
        severity = get_current_severity()

        # Log the attack
        log_attack(
            src_ip=src_ip,
            attack_type=label,
            severity=severity,
            details={
                "dst_ip":     event["dst_ip"],
                "dst_port":   event["dst_port"],
                "protocol":   event["protocol"],
                "confidence": confidence,
            },
        )

        # Auto-block IP (skip private/loopback IPs)
        if not _is_private(src_ip) and not is_blocked(src_ip):
            block_ip(src_ip, attack_type=label, reason=f"Auto-blocked: confidence {confidence:.2f}")

        # Send email alert
        send_alert(
            src_ip=src_ip,
            attack_type=label,
            severity=severity,
            details={
                "dst_ip":     event["dst_ip"],
                "dst_port":   event["dst_port"],
                "confidence": f"{confidence:.2%}",
            },
        )
    else:
        _stats["normal_packets"] += 1


def _is_private(ip: str) -> bool:
    """Returns True if IP is private/loopback (skip blocking these)."""
    private_prefixes = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                        "172.19.", "172.2", "127.", "0.", "169.254.")
    return any(ip.startswith(p) for p in private_prefixes)


# ─── Capture thread ───────────────────────────────────────────────────────────

def _capture_loop(iface, bpf_filter):
    """Main capture loop — runs in a background thread."""
    global _capture_running, _stats

    log_event(f"Packet capture started on interface: {iface or 'auto'}", "INFO")
    _stats["start_time"] = datetime.utcnow().isoformat() + "Z"

    try:
        from scapy.all import sniff
        sniff(
            iface=iface,
            filter=bpf_filter,
            prn=_handle_packet,
            store=False,
            stop_filter=lambda _: not _capture_running,
        )
    except Exception as e:
        log_event(f"Packet capture error: {e}", "ERROR")
    finally:
        _capture_running = False
        log_event("Packet capture stopped.", "INFO")


def start_capture(iface=None, bpf_filter="ip"):
    """Start background packet capture. Returns immediately."""
    global _capture_running, _capture_thread

    if _capture_running:
        return {"status": "already_running"}

    _capture_running = True
    _capture_thread = threading.Thread(
        target=_capture_loop,
        args=(iface, bpf_filter),
        daemon=True,
    )
    _capture_thread.start()
    return {"status": "started"}


def stop_capture():
    """Signal capture to stop."""
    global _capture_running
    _capture_running = False
    return {"status": "stopped"}


# ─── Demo / simulation mode ───────────────────────────────────────────────────
# When Scapy is unavailable or for testing, inject synthetic traffic.

import random

_DEMO_IPS      = ["203.0.113.5", "198.51.100.22", "45.33.32.156", "192.168.1.10"]
_DEMO_LABELS   = ["Normal"] * 12 + ["DDoS", "Probe", "R2L", "U2R"]
_DEMO_PORTS    = [80, 443, 22, 23, 3306, 8080, 53]
_DEMO_PROTOS   = ["tcp", "udp", "icmp"]


def _demo_loop():
    global _capture_running, _stats
    log_event("Demo mode: synthetic traffic simulation active.", "INFO")
    _stats["start_time"] = datetime.utcnow().isoformat() + "Z"

    while _capture_running:
        src_ip   = random.choice(_DEMO_IPS)
        label    = random.choice(_DEMO_LABELS)
        is_atk   = label != "Normal"
        pkt_size = random.randint(64, 1500)
        dst_port = random.choice(_DEMO_PORTS)
        proto    = random.choice(_DEMO_PROTOS)

        event = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "src_ip":    src_ip,
            "dst_ip":    "192.168.1.1",
            "src_port":  random.randint(1024, 65535),
            "dst_port":  dst_port,
            "protocol":  proto,
            "label":     label,
            "is_attack": is_atk,
            "confidence": round(random.uniform(0.70, 0.99), 4) if is_atk else round(random.uniform(0.95, 0.999), 4),
            "pkt_size":  pkt_size,
        }
        _traffic_buffer.append(event)

        if is_atk:
            _stats["attack_packets"] += 1
            severity = get_current_severity()
            log_attack(
                src_ip=src_ip,
                attack_type=label,
                severity=severity,
                details={"dst_port": dst_port, "protocol": proto},
            )
            if not _is_private(src_ip) and not is_blocked(src_ip):
                block_ip(src_ip, attack_type=label)
        else:
            _stats["normal_packets"] += 1

        _stats["total_packets"] += 1
        # Slightly longer delay for a more stable appearance
        time.sleep(random.uniform(0.5, 2.0))   # simulate realistic pkt rate

    _capture_running = False


def start_demo():
    """Start synthetic traffic demo (no Scapy required)."""
    global _capture_running, _capture_thread
    if _capture_running:
        return {"status": "already_running"}
    _capture_running = True
    _capture_thread = threading.Thread(target=_demo_loop, daemon=True)
    _capture_thread.start()
    return {"status": "demo_started"}
