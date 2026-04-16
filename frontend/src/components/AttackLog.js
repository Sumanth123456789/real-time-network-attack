import React, { useState, useEffect, useCallback } from "react";
import { getAttacks } from "../api";

export default function AttackLog() {
  const [attacks, setAttacks] = useState([]);
  const [filter, setFilter]   = useState("all");

  const fetch = useCallback(async () => {
    try { setAttacks((await getAttacks(200)).reverse()); }
    catch (_) {}
  }, []);

  useEffect(() => {
    fetch();
    const id = setInterval(fetch, 3000);
    return () => clearInterval(id);
  }, [fetch]);

  const types = ["all", "DDoS", "Probe", "R2L", "U2R"];
  const filtered = filter === "all" ? attacks : attacks.filter(a => a.attack_type === filter);

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">Attack Log ({filtered.length})</div>
        <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
          {types.map(t => (
            <button key={t} onClick={() => setFilter(t)}
              className={`btn btn-sm ${filter === t ? "btn-primary" : "btn-ghost"}`}>
              {t}
            </button>
          ))}
        </div>
      </div>

      <div className="ng-table-wrap" style={{ maxHeight:"calc(100vh - 220px)", overflowY:"auto" }}>
        <table className="ng-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Source IP</th>
              <th>Attack Type</th>
              <th>Severity</th>
              <th>Dst Port</th>
              <th>Protocol</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr><td colSpan={7} style={{ textAlign:"center", padding:"40px 0", color:"var(--text-muted)" }}>
                No attacks recorded.
              </td></tr>
            ) : filtered.map((a, i) => {
              const sevColor = { HIGH:"var(--severity-high)", MEDIUM:"var(--severity-medium)", LOW:"var(--severity-low)", NONE:"var(--severity-none)" }[a.severity] || "var(--text-muted)";
              return (
                <tr key={i}>
                  <td style={{ color:"var(--text-muted)", fontSize:"0.72rem" }}>
                    {a.timestamp?.slice(0,19).replace("T"," ")}
                  </td>
                  <td style={{ color:"var(--neon-red)" }}>{a.src_ip}</td>
                  <td><span className={`label-chip ${a.attack_type}`}>{a.attack_type}</span></td>
                  <td style={{ color: sevColor, fontWeight:700, fontFamily:"var(--font-mono)", fontSize:"0.72rem" }}>
                    {a.severity || "—"}
                  </td>
                  <td>{a.details?.dst_port || "—"}</td>
                  <td style={{ color:"var(--neon-blue)", textTransform:"uppercase" }}>
                    {a.details?.protocol || "—"}
                  </td>
                  <td>{a.details?.confidence || "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
