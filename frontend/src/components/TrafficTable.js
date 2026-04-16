import React, { useState, useEffect, useCallback } from "react";
import { getTraffic } from "../api";

export default function TrafficTable() {
  const [packets, setPackets] = useState([]);
  const [filter, setFilter]   = useState("all");  // "all" | "attacks" | "normal"

  const fetch = useCallback(async () => {
    try {
      const data = await getTraffic(100);
      setPackets(data.reverse());    // newest first
    } catch (_) {}
  }, []);

  useEffect(() => {
    fetch();
    const id = setInterval(fetch, 1500);
    return () => clearInterval(id);
  }, [fetch]);

  const filtered = filter === "all"     ? packets
                 : filter === "attacks" ? packets.filter(p => p.is_attack)
                 :                        packets.filter(p => !p.is_attack);

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          <span className="dot" /> Live Packet Stream
        </div>
        <div style={{ display:"flex", gap:8 }}>
          {["all","attacks","normal"].map(f => (
            <button
              key={f}
              onClick={() => setFilter(f)}
              className={`btn btn-sm ${filter === f ? "btn-primary" : "btn-ghost"}`}
              style={{ textTransform:"capitalize" }}
            >
              {f}
            </button>
          ))}
        </div>
      </div>

      <div className="ng-table-wrap" style={{ maxHeight: "calc(100vh - 220px)", overflowY:"auto" }}>
        <table className="ng-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Source IP</th>
              <th>Dest IP</th>
              <th>Src Port</th>
              <th>Dst Port</th>
              <th>Protocol</th>
              <th>Size</th>
              <th>Label</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr><td colSpan={9} style={{ textAlign:"center", padding:"40px 0", color:"var(--text-muted)" }}>
                No packets captured. Start capture from the sidebar.
              </td></tr>
            ) : filtered.map((p, i) => (
              <tr key={i}>
                <td style={{ color:"var(--text-muted)", fontSize:"0.72rem" }}>
                  {p.timestamp?.slice(11,19) || "—"}
                </td>
                <td style={{ color: p.is_attack ? "var(--neon-red)" : "var(--text-primary)" }}>
                  {p.src_ip}
                </td>
                <td>{p.dst_ip || "—"}</td>
                <td>{p.src_port || "—"}</td>
                <td>{p.dst_port || "—"}</td>
                <td style={{ color:"var(--neon-blue)", textTransform:"uppercase" }}>
                  {p.protocol || "—"}
                </td>
                <td>{p.pkt_size ? `${p.pkt_size}B` : "—"}</td>
                <td><span className={`label-chip ${p.label}`}>{p.label || "?"}</span></td>
                <td style={{ color:"var(--text-secondary)" }}>
                  {p.confidence != null ? `${(p.confidence * 100).toFixed(1)}%` : "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
