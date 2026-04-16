"""
feature_extractor.py — Extracts ML-ready features from raw Scapy packets.

The features mirror the NSL-KDD dataset columns used during training,
computed from live packet data (simplified approximation).
"""

import time
from collections import defaultdict, deque

# ─── Flow tracker for per-connection statistics ───────────────────────────────
# Keyed by (src_ip, dst_ip, dst_port, protocol)
_flow_store: dict = defaultdict(lambda: {
    "start_time": time.time(),
    "pkt_count": 0,
    "byte_count": 0,
    "flags": [],
})

# Rolling window of recent (src_ip, dst_port) hits for "count" features
_recent_connections: deque = deque(maxlen=500)

# Protocol maps
PROTO_MAP = {"tcp": 6, "udp": 17, "icmp": 1}
SERVICE_MAP = {
    80: "http", 443: "https", 21: "ftp", 22: "ssh", 23: "telnet",
    25: "smtp", 53: "domain", 110: "pop3", 143: "imap", 3306: "mysql",
}


def extract_features(packet) -> dict | None:
    """
    Extract a feature dictionary from a Scapy packet.
    Returns None if the packet doesn't have enough info.
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP

        if not packet.haslayer(IP):
            return None

        ip_layer  = packet[IP]
        src_ip    = ip_layer.src
        dst_ip    = ip_layer.dst
        proto_num = ip_layer.proto           # 6=TCP, 17=UDP, 1=ICMP

        # Determine protocol string
        proto_str = {6: "tcp", 17: "udp", 1: "icmp"}.get(proto_num, "other")

        dst_port = 0
        src_port = 0
        tcp_flags = 0

        if packet.haslayer(TCP):
            src_port  = packet[TCP].sport
            dst_port  = packet[TCP].dport
            tcp_flags = int(packet[TCP].flags)
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        # Service
        service = SERVICE_MAP.get(dst_port, "other")

        pkt_len = len(packet)

        # Update flow store
        flow_key = (src_ip, dst_ip, dst_port, proto_str)
        flow = _flow_store[flow_key]
        flow["pkt_count"] += 1
        flow["byte_count"] += pkt_len
        flow["flags"].append(tcp_flags)

        # Count recent connections to same dst_ip / same dst_port
        now = time.time()
        _recent_connections.append((now, src_ip, dst_ip, dst_port))

        # Count connections in last 2 seconds (NSL-KDD "count" feature)
        window_start = now - 2
        same_host_count = sum(
            1 for t, si, di, dp in _recent_connections
            if t >= window_start and di == dst_ip
        )
        same_srv_count = sum(
            1 for t, si, di, dp in _recent_connections
            if t >= window_start and dp == dst_port
        )

        # SYN flood indicator
        syn_flag  = 1 if (tcp_flags & 0x02) else 0
        ack_flag  = 1 if (tcp_flags & 0x10) else 0
        fin_flag  = 1 if (tcp_flags & 0x01) else 0
        rst_flag  = 1 if (tcp_flags & 0x04) else 0

        duration = time.time() - flow["start_time"]

        features = {
            # Raw metadata (not fed to model)
            "_src_ip":   src_ip,
            "_dst_ip":   dst_ip,
            "_src_port": src_port,
            "_dst_port": dst_port,
            "_raw_proto": proto_str,

            # ── NSL-KDD-aligned features ──────────────────────────────────────
            "duration":              round(duration, 4),
            "protocol_type":         proto_num,          # encoded as int
            "service":               _encode_service(service),
            "flag":                  tcp_flags,
            "src_bytes":             pkt_len,
            "dst_bytes":             0,                   # only inbound captured
            "land":                  int(src_ip == dst_ip),
            "wrong_fragment":        0,
            "urgent":                0,
            "hot":                   0,
            "num_failed_logins":     0,
            "logged_in":             0,
            "num_compromised":       0,
            "root_shell":            0,
            "su_attempted":          0,
            "num_root":              0,
            "num_file_creations":    0,
            "num_shells":            0,
            "num_access_files":      0,
            "num_outbound_cmds":     0,
            "is_host_login":         0,
            "is_guest_login":        0,
            "count":                 same_host_count,
            "srv_count":             same_srv_count,
            "serror_rate":           _syn_error_rate(src_ip, dst_ip),
            "srv_serror_rate":       0.0,
            "rerror_rate":           0.0,
            "srv_rerror_rate":       0.0,
            "same_srv_rate":         _same_srv_rate(dst_ip),
            "diff_srv_rate":         0.0,
            "srv_diff_host_rate":    0.0,
            "dst_host_count":        same_host_count,
            "dst_host_srv_count":    same_srv_count,
            "dst_host_same_srv_rate": _same_srv_rate(dst_ip),
            "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 0.0,
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate":  _syn_error_rate(src_ip, dst_ip),
            "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate":  0.0,
            "dst_host_srv_rerror_rate": 0.0,
            # Extra derived
            "syn_flag":   syn_flag,
            "ack_flag":   ack_flag,
            "fin_flag":   fin_flag,
            "rst_flag":   rst_flag,
        }
        return features

    except Exception:
        return None


# ─── Helper encoders ──────────────────────────────────────────────────────────

def _encode_service(svc: str) -> int:
    services = [
        "http","https","ftp","ssh","telnet","smtp",
        "domain","pop3","imap","mysql","other"
    ]
    try:
        return services.index(svc)
    except ValueError:
        return len(services)


def _syn_error_rate(src_ip: str, dst_ip: str) -> float:
    """Estimate rate of SYN packets without ACK (SYN flood indicator)."""
    window_start = time.time() - 2
    total = syn_no_ack = 0
    for t, si, di, dp in _recent_connections:
        if t >= window_start and si == src_ip and di == dst_ip:
            total += 1
    # Approximate — a real implementation needs per-packet flag tracking
    return min(1.0, total / 100) if total else 0.0


def _same_srv_rate(dst_ip: str) -> float:
    window_start = time.time() - 2
    recent = [(dp, ) for t, si, di, dp in _recent_connections
               if t >= window_start and di == dst_ip]
    if not recent:
        return 0.0
    most_common_port = max(set(recent), key=recent.count)
    return recent.count(most_common_port) / len(recent)


def get_feature_names() -> list[str]:
    """Return ordered list of feature names for the ML model."""
    return [
        "duration", "protocol_type", "service", "flag",
        "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
        "hot", "num_failed_logins", "logged_in", "num_compromised",
        "root_shell", "su_attempted", "num_root", "num_file_creations",
        "num_shells", "num_access_files", "num_outbound_cmds",
        "is_host_login", "is_guest_login", "count", "srv_count",
        "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
        "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
        "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
        "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
        "dst_host_srv_serror_rate", "dst_host_rerror_rate",
        "dst_host_srv_rerror_rate",
    ]
