import React, { useState, useEffect, useRef } from "react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer, Legend,
} from "recharts";
import { getStats, getTraffic, getAttacks } from "../api";

// Colors for attack type charts
const ATTACK_COLORS = {
  DDoS:    "#ff7b72",
  Probe:   "#58a6ff",
  R2L:     "#ffa657",
  U2R:     "#bc8cff",
  Normal:  "#3fb950",
  Unknown: "#8b949e",
};

const COLORS = Object.values(ATTACK_COLORS);

// Custom recharts tooltip
const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background: "rgba(22,27,34,0.95)",
      border: "1px solid rgba(48,54,61,.8)",
      borderRadius: 8, padding: "10px 14px",
      fontSize: "0.78rem", color: "#e6edf3",
    }}>
      {label && <p style={{ color: "#8b949e", marginBottom: 4 }}>{label}</p>}
      {payload.map((p, i) => (
        <p key={i} style={{ color: p.fill || p.color || "#58a6ff" }}>
          {p.name}: <strong>{p.value}</strong>
        </p>
      ))}
    </div>
  );
};

export default function Dashboard({ severity }) {
  const [stats, setStats]       = useState(null);
  const [traffic, setTraffic]   = useState([]);
  const [chartData, setChartData] = useState([]);
  const [pieData, setPieData]   = useState([]);
  const [recentAttacks, setRecentAttacks] = useState([]);
  const timerRef = useRef(null);

  const fetchAll = async () => {
    try {
      const [s, t, a] = await Promise.all([getStats(), getTraffic(80), getAttacks(10)]);
      setStats(s);
      setRecentAttacks(a.slice(-5).reverse());

      // Build time-series area chart data from last 20 traffic events
      const sliced = t.slice(-20);
      setChartData(prev => {
        const next = [...prev, ...sliced.map(e => ({
          time:   e.timestamp?.slice(11, 19) ?? "",
          attacks: e.is_attack ? 1 : 0,
          normal:  e.is_attack ? 0 : 1,
          size:    e.pkt_size || 0,
        }))].slice(-30);
        return next;
      });

      // Pie chart data from attack_types map
      const types = s.attack_types || {};
      setPieData(Object.entries(types).map(([name, value]) => ({ name, value })));
    } catch (_) {}
  };

  useEffect(() => {
    fetchAll();
    timerRef.current = setInterval(fetchAll, 2000);
    return () => clearInterval(timerRef.current);
  }, []);

  const attacks  = stats?.attack_count ?? 0;
  const total    = stats?.total_packets ?? 0;
  const normal   = stats?.normal_count ?? 0;
  const attackPct = total > 0 ? ((attacks / total) * 100).toFixed(1) : "0.0";

  return (
    <div>
      {/* Stat Cards */}
      <div className="stats-grid">
        {[
          { label: "Total Packets", value: total.toLocaleString(), sub: "captured", color: "var(--neon-blue)" },
          { label: "Attacks Detected", value: attacks, sub: `${attackPct}% of traffic`, color: "var(--neon-red)" },
          { label: "Normal Traffic", value: normal.toLocaleString(), sub: "packets", color: "var(--neon-green)" },
          { label: "Threat Level", value: severity || "NONE", sub: "current severity", color:
            severity === "HIGH" ? "var(--neon-red)" : severity === "MEDIUM" ? "var(--neon-orange)" :
            severity === "LOW"  ? "var(--neon-orange)" : "var(--severity-none)" },
        ].map(s => (
          <div className="stat-card" key={s.label} style={{ "--accent-color": s.color }}>
            <div className="stat-label">{s.label}</div>
            <div className="stat-value">{s.value}</div>
            <div className="stat-sub">{s.sub}</div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="dashboard-grid" style={{ marginBottom: 16 }}>
        {/* Area chart — live traffic */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">
              <span className="dot" /> Live Traffic Stream
            </div>
            <span style={{ fontSize: "0.72rem", color: "var(--text-muted)", fontFamily: "var(--font-mono)" }}>
              last 30 events
            </span>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={chartData}>
              <defs>
                <linearGradient id="gradAtk" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#ff7b72" stopOpacity={0.4}/>
                  <stop offset="95%" stopColor="#ff7b72" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="gradNrm" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#3fb950" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="#3fb950" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <XAxis dataKey="time" tick={{ fill: "#484f58", fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: "#484f58", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
              <Tooltip content={<CustomTooltip />} />
              <Area type="monotone" dataKey="attacks" name="Attacks" stroke="#ff7b72" fill="url(#gradAtk)" strokeWidth={2} dot={false} />
              <Area type="monotone" dataKey="normal"  name="Normal"  stroke="#3fb950" fill="url(#gradNrm)" strokeWidth={2} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Pie chart — attack types */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">Attack Types</div>
          </div>
          {pieData.length === 0 ? (
            <div style={{ textAlign:"center", padding:"60px 0", color:"var(--text-muted)", fontSize:"0.82rem" }}>
              No attacks detected yet
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={pieData} cx="50%" cy="50%" innerRadius={55} outerRadius={80}
                  dataKey="value" nameKey="name" paddingAngle={3}>
                  {pieData.map((entry, i) => (
                    <Cell key={i} fill={ATTACK_COLORS[entry.name] || COLORS[i % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip content={<CustomTooltip />} />
                <Legend formatter={(val) => <span style={{ fontSize: "0.75rem", color: "var(--text-secondary)" }}>{val}</span>} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Bar chart + Recent Attacks */}
      <div className="dashboard-grid">
        <div className="card">
          <div className="card-header">
            <div className="card-title">Attack Distribution</div>
          </div>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={pieData}>
              <XAxis dataKey="name" tick={{ fill: "#484f58", fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: "#484f58", fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="value" name="Count" radius={[4,4,0,0]}>
                {pieData.map((entry, i) => (
                  <Cell key={i} fill={ATTACK_COLORS[entry.name] || COLORS[i % COLORS.length]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Recent attacks mini list */}
        <div className="card">
          <div className="card-header">
            <div className="card-title">Recent Attacks</div>
          </div>
          {recentAttacks.length === 0 ? (
            <p style={{ color:"var(--text-muted)", fontSize:"0.82rem", textAlign:"center", padding:"30px 0" }}>No attacks detected</p>
          ) : (
            <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
              {recentAttacks.map((a, i) => (
                <div key={i} style={{
                  display:"flex", justifyContent:"space-between", alignItems:"center",
                  padding:"8px 12px", background:"var(--bg-glass)",
                  borderRadius:8, border:"1px solid var(--border)",
                }}>
                  <div>
                    <div style={{ fontFamily:"var(--font-mono)", fontSize:"0.78rem", color:"var(--neon-red)" }}>
                      {a.src_ip}
                    </div>
                    <div style={{ fontSize:"0.7rem", color:"var(--text-muted)" }}>
                      {a.timestamp?.slice(0,19).replace("T"," ")}
                    </div>
                  </div>
                  <span className={`label-chip ${a.attack_type}`}>{a.attack_type}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
