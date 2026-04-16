import React, { useState, useEffect, useCallback } from "react";
import "./index.css";
import Dashboard from "./components/Dashboard";
import TrafficTable from "./components/TrafficTable";
import AttackLog from "./components/AttackLog";
import BlockedIPs from "./components/BlockedIPs";
import ChatBot from "./components/ChatBot";
import LogViewer from "./components/LogViewer";
import { getStatus, startCapture, stopCapture } from "./api";

// ── Icons (inline SVG for zero dependencies) ───────────────────────────
const Icon = ({ name }) => {
  const icons = {
    dashboard: <path d="M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z" />,
    traffic: <path d="M1 9l2 2c4.97-4.97 13.03-4.97 18 0l2-2C16.93 2.93 7.08 2.93 1 9zm8 8l3 3 3-3a4.237 4.237 0 00-6 0zm-4-4l2 2a7.074 7.074 0 0110 0l2-2C15.14 9.14 8.87 9.14 5 13z" />,
    shield: <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z" />,
    block: <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.68L5.68 16.9C4.63 15.55 4 13.85 4 12zm8 8c-1.85 0-3.55-.63-4.9-1.68l11.22-11.22C19.37 8.45 20 10.15 20 12c0 4.42-3.58 8-8 8z" />,
    log: <path d="M14 2H6c-1.1 0-1.99.9-1.99 2L4 20c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-5V3.5L18.5 9H13z" />,
    chat: <path d="M20 2H4c-1.1 0-2 .9-2 2v18l4-4h14c1.1 0 2-.9 2-2V4c0-1.1-.9-2-2-2zm-2 12H6v-2h12v2zm0-3H6V9h12v2zm0-3H6V6h12v2z" />,
    attack: <path d="M12 2L4.5 20.29l.71.71L12 18l6.79 3 .71-.71z" />,
  };
  return (
    <svg className="icon" viewBox="0 0 24 24" fill="currentColor">
      {icons[name] || null}
    </svg>
  );
};

// ── Navigation config ──────────────────────────────────────────────────
const NAV = [
  { id: "dashboard", label: "Dashboard", icon: "dashboard" },
  { id: "traffic", label: "Live Traffic", icon: "traffic" },
  { id: "attacks", label: "Attack Log", icon: "attack" },
  { id: "blocked", label: "Blocked IPs", icon: "block" },
  { id: "logs", label: "Event Logs", icon: "log" },
  { id: "chat", label: "AI Chatbot", icon: "chat" },
];

// ── Severity dot ───────────────────────────────────────────────────────
function SeverityDot({ severity }) {
  const colors = { NONE: "#8b949e", LOW: "#ffa657", MEDIUM: "#f0883e", HIGH: "#ff4444" };
  return (
    <span
      style={{
        display: "inline-block",
        width: 8, height: 8,
        borderRadius: "50%",
        background: colors[severity] || colors.NONE,
        marginRight: 6,
        boxShadow: `0 0 6px ${colors[severity] || colors.NONE}`,
      }}
    />
  );
}

export default function App() {
  const [page, setPage] = useState("dashboard");
  const [status, setStatus] = useState(null);
  const [capturing, setCapturing] = useState(false);
  const [severity, setSeverity] = useState("NONE");

  // Poll status every 3 s
  const fetchStatus = useCallback(async () => {
    try {
      const s = await getStatus();
      setStatus(s);
      setSeverity(s.severity || "NONE");
      setCapturing(s.capture_running || false);
    } catch (_) { }
  }, []);

  useEffect(() => {
    fetchStatus();
    const id = setInterval(fetchStatus, 3000);
    return () => clearInterval(id);
  }, [fetchStatus]);

  const handleToggleCapture = async () => {
    if (capturing) {
      await stopCapture();
    } else {
      await startCapture("demo");
    }
    fetchStatus();
  };

  const renderPage = () => {
    switch (page) {
      case "dashboard": return <Dashboard severity={severity} />;
      case "traffic": return <TrafficTable />;
      case "attacks": return <AttackLog />;
      case "blocked": return <BlockedIPs />;
      case "logs": return <LogViewer />;
      case "chat": return <ChatBot />;
      default: return <Dashboard severity={severity} />;
    }
  };

  return (
    <div className="app-layout">
      {/* ── Sidebar ── */}
      <aside className="sidebar">
        <div className="sidebar-logo">
          <h1>⬡ Real-time Network Attack Detection System</h1>
          <span>AI Security System</span>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section-label">Navigation</div>
          {NAV.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${page === item.id ? "active" : ""}`}
              onClick={() => setPage(item.id)}
            >
              <Icon name={item.icon} />
              <span>{item.label}</span>
            </button>
          ))}

          <div className="nav-section-label" style={{ marginTop: 16 }}>Controls</div>
          <button
            className={`nav-item ${capturing ? "active" : ""}`}
            onClick={handleToggleCapture}
            style={{ color: capturing ? "var(--neon-green)" : "var(--text-secondary)" }}
          >
            <Icon name="traffic" />
            <span>{capturing ? "Stop Capture" : "Start Capture"}</span>
          </button>
        </nav>

        {/* Severity indicator at bottom */}
        <div style={{ padding: "16px 20px", borderTop: "1px solid var(--border)" }}>
          <div style={{ fontSize: "0.68rem", color: "var(--text-muted)", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.1em" }}>
            Threat Level
          </div>
          <div className={`severity-badge ${severity}`}>
            <SeverityDot severity={severity} />
            {severity}
          </div>
        </div>
      </aside>

      {/* ── Main Content ── */}
      <main className="main-content">
        {/* Top bar */}
        <div className="page-header">
          <div>
            <h2 className="page-title">{NAV.find(n => n.id === page)?.label || "Dashboard"}</h2>
            <p className="page-subtitle">
              {status
                ? `${status.total_packets?.toLocaleString() ?? 0} packets · ${status.attack_packets ?? 0} attacks · ${capturing ? "● Capturing" : "○ Idle"}`
                : "Connecting to backend..."}
            </p>
          </div>
          <div className={`severity-badge ${severity}`}>
            <SeverityDot severity={severity} />
            {severity} THREAT
          </div>
        </div>

        {renderPage()}
      </main>
    </div>
  );
}
