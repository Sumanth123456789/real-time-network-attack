"""
predictor.py — Real-time prediction pipeline using the trained Random Forest model.

Loads model + scaler from disk, receives feature vectors, and returns
predictions with attack type and confidence score.
"""

import os
import pickle
import numpy as np
from datetime import datetime, timedelta
from collections import deque

from config import MODEL_PATH, SCALER_PATH, ENCODER_PATH, SEVERITY_THRESHOLDS, SEVERITY_WINDOW_SECONDS
from feature_extractor import get_feature_names
from logger import log_event

# ─── Model loading ────────────────────────────────────────────────────────────
_model   = None
_scaler  = None
_encoder = None

# NSL-KDD label categories
ATTACK_CATEGORIES = {
    "normal": "Normal",
    "dos":    "DDoS",
    "probe":  "Probe",
    "r2l":    "R2L",
    "u2r":    "U2R",
}

# Recent attack timestamps for severity calculation
_recent_attack_times: deque = deque()


def load_model():
    """Load the trained model, scaler, and label encoder from disk."""
    global _model, _scaler, _encoder

    if not os.path.exists(MODEL_PATH):
        log_event(
            f"Model file not found at {MODEL_PATH}. Run model/train_model.py first.",
            "WARNING"
        )
        return False

    with open(MODEL_PATH, "rb")  as f: _model   = pickle.load(f)
    with open(SCALER_PATH, "rb") as f: _scaler  = pickle.load(f)
    if os.path.exists(ENCODER_PATH):
        with open(ENCODER_PATH, "rb") as f: _encoder = pickle.load(f)

    log_event("AI model loaded successfully.", "INFO")
    return True


def _model_ready() -> bool:
    return _model is not None and _scaler is not None


def predict(features: dict) -> dict:
    """
    Run the ML model on a feature dict extracted by feature_extractor.

    Returns:
        {
            "label":       "Normal" | "DDoS" | "Probe" | "R2L" | "U2R",
            "is_attack":   bool,
            "confidence":  float,   # 0-1
            "src_ip":      str,
            "raw_label":   str,     # model's raw output class
        }
    """
    src_ip = features.get("_src_ip", "0.0.0.0")

    if not _model_ready():
        # Fallback: heuristic prediction when model isn't loaded
        return _heuristic_predict(features, src_ip)

    try:
        # Build feature vector in the correct order
        feature_names = get_feature_names()
        vec = np.array([[features.get(fn, 0) for fn in feature_names]], dtype=float)

        # Scale
        vec_scaled = _scaler.transform(vec)

        # Predict
        raw_label  = _model.predict(vec_scaled)[0]
        proba      = _model.predict_proba(vec_scaled)[0]
        confidence = float(np.max(proba))

        # Map to category
        label = _map_label(str(raw_label))
        is_attack = label != "Normal"

        if is_attack:
            _recent_attack_times.append(datetime.utcnow())

        return {
            "label":      label,
            "is_attack":  is_attack,
            "confidence": round(confidence, 4),
            "src_ip":     src_ip,
            "raw_label":  str(raw_label),
        }

    except Exception as e:
        log_event(f"Prediction error: {e}", "ERROR")
        return _heuristic_predict(features, src_ip)


def _map_label(raw: str) -> str:
    """Map NSL-KDD raw label to friendly category name."""
    raw_lc = raw.lower()
    # Direct matches
    for key, friendly in ATTACK_CATEGORIES.items():
        if key in raw_lc:
            return friendly
    # NSL-KDD specific subtypes
    dos_types    = ["neptune","smurf","pod","teardrop","back","land","process","apache","udpstorm","mailbomb","worm"]
    probe_types  = ["satan","ipsweep","nmap","portsweep","mscan","saint"]
    r2l_types    = ["guess_passwd","ftp_write","imap","phf","multihop","warezmaster","warezclient","spy","xlock","xsnoop","sendmail","named","snmpgetattack","snmpguess","httptunnel","rusersd","rexd","ps"]
    u2r_types    = ["buffer_overflow","loadmodule","rootkit","perl","sqlattack","xterm","ps"]
    if any(t in raw_lc for t in dos_types):    return "DDoS"
    if any(t in raw_lc for t in probe_types):  return "Probe"
    if any(t in raw_lc for t in r2l_types):    return "R2L"
    if any(t in raw_lc for t in u2r_types):    return "U2R"
    if raw_lc == "normal":                      return "Normal"
    return "Unknown Attack"


def _heuristic_predict(features: dict, src_ip: str) -> dict:
    """Simple rule-based fallback when model is not loaded."""
    count       = features.get("count", 0)
    syn_flag    = features.get("syn_flag", 0)
    protocol    = features.get("_raw_proto", "tcp")
    dst_port    = features.get("_dst_port", 0)
    src_bytes   = features.get("src_bytes", 0)

    # DDoS: high connection count + SYN flood
    if count > 100 and syn_flag:
        label, is_attack = "DDoS", True
    # Probe: scanning many ports quickly
    elif count > 60 and protocol in ("tcp", "udp"):
        label, is_attack = "Probe", True
    # R2L: connection to sensitive service ports without SYN
    elif dst_port in (22, 23, 21) and not syn_flag and src_bytes > 1200:
        label, is_attack = "R2L", True
    else:
        label, is_attack = "Normal", False

    if is_attack:
        _recent_attack_times.append(datetime.utcnow())

    return {
        "label":      label,
        "is_attack":  is_attack,
        "confidence": 0.75 if is_attack else 0.90,
        "src_ip":     src_ip,
        "raw_label":  label,
        "heuristic":  True,
    }


def get_current_severity() -> str:
    """
    Calculate current threat severity based on recent attack rate.
    Returns "LOW" | "MEDIUM" | "HIGH" | "NONE"
    """
    cutoff = datetime.utcnow() - timedelta(seconds=SEVERITY_WINDOW_SECONDS)
    # Prune old entries
    while _recent_attack_times and _recent_attack_times[0] < cutoff:
        _recent_attack_times.popleft()

    count = len(_recent_attack_times)

    if count == 0:
        return "NONE"
    if count >= SEVERITY_THRESHOLDS["high"]:
        return "HIGH"
    if count >= SEVERITY_THRESHOLDS["medium"]:
        return "MEDIUM"
    return "LOW"
