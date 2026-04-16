/**
 * api.js — Centralised API service layer for the Attack Detection frontend.
 * All backend calls go through this file.
 */

const BASE = "/api";   // proxied to Flask on port 5000 via package.json

async function request(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...options.headers },
    ...options,
  });
  if (!res.ok) throw new Error(`API error ${res.status}: ${res.statusText}`);
  return res.json();
}

const post = (path, body) =>
  request(path, { method: "POST", body: JSON.stringify(body) });

// ── Status & Traffic ─────────────────────────────────────────────
export const getStatus   = () => request("/status");
export const getTraffic  = (limit = 50) => request(`/traffic?limit=${limit}`);
export const getAttacks  = (limit = 100) => request(`/attacks?limit=${limit}`);
export const getStats    = () => request("/stats");
export const getSeverity = () => request("/severity");
export const getLogs     = (limit = 100) => request(`/logs?limit=${limit}`);

// ── Firewall ─────────────────────────────────────────────────────
export const getBlocked = () => request("/blocked");
export const blockIP    = (ip, attack_type, reason) => post("/block", { ip, attack_type, reason });
export const unblockIP  = (ip) => post("/unblock", { ip });

// ── Capture Control ───────────────────────────────────────────────
export const startCapture = (mode = "demo") => post("/capture/start", { mode });
export const stopCapture  = () => post("/capture/stop", {});

// ── Chatbot ───────────────────────────────────────────────────────
export const sendChat   = (message, session_id = "default") =>
  post("/chat", { message, session_id });
export const resetChat  = (session_id = "default") =>
  post("/chat/reset", { session_id });
