"""
app.py — Main Flask server for the Real-time Network Attack Detection System.

REST API Endpoints:
  GET  /api/status                 — system status
  GET  /api/traffic                — recent captured packets
  GET  /api/attacks                — full attack log
  GET  /api/stats                  — attack statistics for charts
  GET  /api/severity               — current threat level
  GET  /api/blocked                — list of blocked IPs
  POST /api/block                  — manually block an IP
  POST /api/unblock                — unblock an IP
  POST /api/capture/start          — start packet capture / demo
  POST /api/capture/stop           — stop capture
  GET  /api/logs                   — recent event log
  POST /api/chat                   — chatbot message
  GET  /api/stream                 — SSE stream for real-time updates
"""

import json
import time
from datetime import datetime
from flask import Flask, jsonify, request, Response, send_from_directory
from flask_cors import CORS

from config import FLASK_HOST, FLASK_PORT, FLASK_DEBUG, CAPTURE_INTERFACE, CAPTURE_FILTER
from logger import log_event, get_recent_events, get_attack_log, get_attack_stats
from predictor import load_model, get_current_severity
from packet_capture import (
    start_capture, stop_capture, start_demo,
    get_traffic_buffer, get_capture_stats, is_running,
)
from firewall import block_ip, unblock_ip, get_blocked_ips
from chatbot_local import chat as chatbot_chat

# ─── Flask setup ──────────────────────────────────────────────────────────────
app = Flask(__name__, static_folder="../frontend/build", static_url_path="")
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Global chatbot conversation histories (keyed by session id)
_chat_sessions: dict[str, list] = {}

# ─── Load AI model at startup ─────────────────────────────────────────────────
load_model()
log_event("Real-time Network Attack Detection backend started.", "INFO")


# ─── Serve React frontend (production build) ──────────────────────────────────
@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_react(path):
    import os
    build_dir = os.path.join(os.path.dirname(__file__), "../frontend/build")
    target = os.path.join(build_dir, path)
    if path and os.path.exists(target):
        return send_from_directory(build_dir, path)
    index = os.path.join(build_dir, "index.html")
    if os.path.exists(index):
        return send_from_directory(build_dir, "index.html")
    return jsonify({"msg": "Frontend not built yet. Run: cd frontend && npm run build"}), 200


# ═══════════════════════════════════════════════════════════════════════════════
# STATUS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/status")
def api_status():
    stats = get_capture_stats()
    return jsonify({
        "status":            "online",
        "capture_running":   is_running(),
        "severity":          get_current_severity(),
        "total_packets":     stats.get("total_packets", 0),
        "attack_packets":    stats.get("attack_packets", 0),
        "normal_packets":    stats.get("normal_packets", 0),
        "capture_start":     stats.get("start_time"),
        "timestamp":         datetime.utcnow().isoformat() + "Z",
    })


# ═══════════════════════════════════════════════════════════════════════════════
# TRAFFIC
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/traffic")
def api_traffic():
    """Return recent captured packet events."""
    limit = int(request.args.get("limit", 50))
    buf = get_traffic_buffer()
    return jsonify(buf[-limit:])


# ═══════════════════════════════════════════════════════════════════════════════
# ATTACKS & STATS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/attacks")
def api_attacks():
    limit = int(request.args.get("limit", 100))
    attacks = get_attack_log()
    return jsonify(attacks[-limit:])


@app.route("/api/stats")
def api_stats():
    """Return attack type counts + severity for charts."""
    stats = get_attack_stats()
    cap   = get_capture_stats()
    return jsonify({
        "attack_types":  stats,             # {"DDoS": 12, "Probe": 4, ...}
        "total_packets": cap.get("total_packets", 0),
        "attack_count":  cap.get("attack_packets", 0),
        "normal_count":  cap.get("normal_packets", 0),
        "severity":      get_current_severity(),
    })


@app.route("/api/severity")
def api_severity():
    return jsonify({"severity": get_current_severity()})


# ═══════════════════════════════════════════════════════════════════════════════
# FIREWALL
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/blocked")
def api_blocked():
    return jsonify(get_blocked_ips())


@app.route("/api/block", methods=["POST"])
def api_block():
    data = request.get_json(force=True) or {}
    ip   = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "Missing 'ip' field"}), 400
    result = block_ip(
        ip,
        attack_type=data.get("attack_type", "Manual"),
        reason=data.get("reason", "Manually blocked via API"),
    )
    return jsonify(result)


@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    data = request.get_json(force=True) or {}
    ip   = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "Missing 'ip' field"}), 400
    result = unblock_ip(ip)
    return jsonify(result)


# ═══════════════════════════════════════════════════════════════════════════════
# CAPTURE CONTROL
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/capture/start", methods=["POST"])
def api_capture_start():
    data   = request.get_json(force=True) or {}
    mode   = data.get("mode", "demo")   # "live" | "demo"
    iface  = data.get("interface", CAPTURE_INTERFACE)
    bpf    = data.get("filter", CAPTURE_FILTER)

    if mode == "live":
        result = start_capture(iface=iface, bpf_filter=bpf)
    else:
        result = start_demo()

    return jsonify(result)


@app.route("/api/capture/stop", methods=["POST"])
def api_capture_stop():
    return jsonify(stop_capture())


# ═══════════════════════════════════════════════════════════════════════════════
# LOGS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/logs")
def api_logs():
    limit = int(request.args.get("limit", 100))
    return jsonify(get_recent_events(limit))


# ═══════════════════════════════════════════════════════════════════════════════
# CHATBOT
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/chat", methods=["POST"])
def api_chat():
    data       = request.get_json(force=True) or {}
    message    = data.get("message", "").strip()
    session_id = data.get("session_id", "default")

    if not message:
        return jsonify({"error": "Missing 'message' field"}), 400

    history = _chat_sessions.get(session_id, [])
    result  = chatbot_chat(user_message=message, conversation_history=history)
    _chat_sessions[session_id] = result.get("history", [])

    return jsonify({
        "reply":      result["reply"],
        "status":     result.get("status", "ok"),
        "session_id": session_id,
    })


@app.route("/api/chat/reset", methods=["POST"])
def api_chat_reset():
    data       = request.get_json(force=True) or {}
    session_id = data.get("session_id", "default")
    _chat_sessions.pop(session_id, None)
    return jsonify({"status": "reset", "session_id": session_id})


# ═══════════════════════════════════════════════════════════════════════════════
# SERVER-SENT EVENTS — real-time stream for dashboard
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/stream")
def api_stream():
    """
    SSE endpoint — pushes a JSON snapshot every second to the React dashboard.
    Connect via EventSource('/api/stream') in the browser.
    """
    last_traffic_idx = [0]

    def event_generator():
        while True:
            buf = get_traffic_buffer()
            new_events = buf[last_traffic_idx[0]:]
            last_traffic_idx[0] = len(buf)

            payload = {
                "traffic":  new_events,
                "severity": get_current_severity(),
                "stats":    get_capture_stats(),
                "ts":       datetime.utcnow().isoformat() + "Z",
            }
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(1)

    return Response(
        event_generator(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ═══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("-" * 60)
    print("     Real-time Network Attack Detection System    ")
    print("          Backend starting on port 5000 ...           ")
    print("-" * 60)
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG, threaded=True)
