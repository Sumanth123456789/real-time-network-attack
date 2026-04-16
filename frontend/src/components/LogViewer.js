import React, { useState, useEffect, useCallback, useRef } from "react";
import { getLogs } from "../api";

export default function LogViewer() {
  const [logs, setLogs]     = useState([]);
  const [autoScroll, setAutoScroll] = useState(true);
  const bottomRef = useRef(null);

  const fetchLogs = useCallback(async () => {
    try { setLogs(await getLogs(200)); }
    catch (_) {}
  }, []);

  useEffect(() => {
    fetchLogs();
    const id = setInterval(fetchLogs, 2000);
    return () => clearInterval(id);
  }, [fetchLogs]);

  useEffect(() => {
    if (autoScroll) bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs, autoScroll]);

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">📋 System Event Log</div>
        <div style={{ display:"flex", gap: 10, alignItems:"center" }}>
          <label style={{ fontSize:"0.75rem", color:"var(--text-muted)", display:"flex", alignItems:"center", gap:6, cursor:"pointer" }}>
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={e => setAutoScroll(e.target.checked)}
              style={{ accentColor:"var(--neon-blue)" }}
            />
            Auto-scroll
          </label>
          <span style={{ fontSize:"0.72rem", fontFamily:"var(--font-mono)", color:"var(--text-muted)" }}>
            {logs.length} events
          </span>
        </div>
      </div>

      <div className="log-stream" style={{ maxHeight:"calc(100vh - 220px)" }}>
        {logs.length === 0 ? (
          <div style={{ textAlign:"center", padding:"40px", color:"var(--text-muted)" }}>
            No events logged yet. Start capture to see events.
          </div>
        ) : logs.map((log, i) => (
          <div className="log-line" key={i}>
            <span className="log-time">
              {log.timestamp?.slice(11,19) || "—"}
            </span>
            <span className={`log-level ${log.level || "INFO"}`}>
              {log.level || "INFO"}
            </span>
            <span className="log-msg">
              {log.message || JSON.stringify(log)}
            </span>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
    </div>
  );
}
