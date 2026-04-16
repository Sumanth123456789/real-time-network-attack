import React, { useState, useEffect, useCallback } from "react";
import { getBlocked, blockIP, unblockIP } from "../api";

export default function BlockedIPs() {
  const [blocked, setBlocked]     = useState([]);
  const [newIP, setNewIP]         = useState("");
  const [loading, setLoading]     = useState(false);

  const fetchBlocked = useCallback(async () => {
    try { setBlocked(await getBlocked()); }
    catch (_) {}
  }, []);

  useEffect(() => {
    fetchBlocked();
    const id = setInterval(fetchBlocked, 5000);
    return () => clearInterval(id);
  }, [fetchBlocked]);

  const handleBlock = async () => {
    if (!newIP.trim()) return;
    setLoading(true);
    try {
      await blockIP(newIP.trim(), "Manual", "Manually blocked from dashboard");
      setNewIP("");
      await fetchBlocked();
    } catch (_) {}
    setLoading(false);
  };

  const handleUnblock = async (ip) => {
    if (!window.confirm(`Unblock IP ${ip}?`)) return;
    try {
      await unblockIP(ip);
      await fetchBlocked();
    } catch (_) {}
  };

  return (
    <div>
      {/* Manual block form */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="card-title">🛡️ Manual IP Block</div>
        </div>
        <div style={{ display:"flex", gap:10, alignItems:"center" }}>
          <input
            type="text"
            value={newIP}
            onChange={e => setNewIP(e.target.value)}
            placeholder="Enter IP address (e.g. 203.0.113.5)"
            className="chat-input"
            style={{ maxWidth: 320 }}
            onKeyDown={e => e.key === "Enter" && handleBlock()}
          />
          <button className="btn btn-danger" onClick={handleBlock} disabled={loading || !newIP.trim()}>
            {loading ? "Blocking…" : "Block IP"}
          </button>
        </div>
      </div>

      {/* Blocked IP list */}
      <div className="card">
        <div className="card-header">
          <div className="card-title">
            Blocked IPs ({blocked.length})
          </div>
        </div>
        <div className="ng-table-wrap" style={{ maxHeight:"calc(100vh - 320px)", overflowY:"auto" }}>
          <table className="ng-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Attack Type</th>
                <th>Reason</th>
                <th>Blocked At</th>
                <th>Firewall</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {blocked.length === 0 ? (
                <tr><td colSpan={6} style={{ textAlign:"center", padding:"40px 0", color:"var(--text-muted)" }}>
                  No IPs currently blocked
                </td></tr>
              ) : blocked.map((b, i) => (
                <tr key={i}>
                  <td style={{ color:"var(--neon-red)", fontWeight:600 }}>{b.ip}</td>
                  <td><span className={`label-chip ${b.attack_type}`}>{b.attack_type || "Manual"}</span></td>
                  <td style={{ color:"var(--text-secondary)", maxWidth:200, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
                    {b.reason || "—"}
                  </td>
                  <td style={{ color:"var(--text-muted)", fontSize:"0.72rem" }}>
                    {b.timestamp?.slice(0,19).replace("T"," ") || "—"}
                  </td>
                  <td>
                    <span style={{
                      display:"inline-flex", alignItems:"center", gap:4,
                      fontSize:"0.72rem", fontFamily:"var(--font-mono)",
                      color: b.firewall_ok ? "var(--neon-green)" : "var(--neon-orange)"
                    }}>
                      {b.firewall_ok ? "✓ Applied" : "⚠ Advisory"}
                    </span>
                  </td>
                  <td>
                    <button className="btn btn-sm btn-success" onClick={() => handleUnblock(b.ip)}>
                      Unblock
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
