import { useState, useEffect } from "react";
import axios from "axios";
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";
import { Shield, Search, AlertTriangle, FileText, Activity, Home, ChevronRight, X } from "lucide-react";

const API = "http://192.168.43.134:8000";

const COLORS = { critical: "#ff4444", high: "#ff8800", medium: "#ffcc00", low: "#00cc44" };

function StatCard({ icon, label, value, color }) {
  return (
    <div style={{ background: "#111827", border: `1px solid ${color}22`, borderRadius: 12, padding: "20px 24px", display: "flex", alignItems: "center", gap: 16 }}>
      <div style={{ background: `${color}22`, borderRadius: 10, padding: 12, fontSize: 24 }}>{icon}</div>
      <div>
        <div style={{ fontSize: 28, fontWeight: "bold", color }}>{value}</div>
        <div style={{ fontSize: 13, color: "#888" }}>{label}</div>
      </div>
    </div>
  );
}

function Sidebar({ page, setPage }) {
  const items = [
    { id: "dashboard", icon: <Home size={18} />, label: "Dashboard" },
    { id: "analyzer", icon: <Search size={18} />, label: "IOC Analyzer" },
    { id: "cases", icon: <FileText size={18} />, label: "Cases" },
    { id: "alerts", icon: <AlertTriangle size={18} />, label: "Live Alerts" },
  ];
  return (
    <div style={{ width: 220, background: "#0d1117", borderRight: "1px solid #1e3a5f", minHeight: "100vh", padding: "24px 0", flexShrink: 0 }}>
      <div style={{ padding: "0 20px 24px", borderBottom: "1px solid #1e3a5f", marginBottom: 16 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <Shield size={24} color="#00b4d8" />
          <span style={{ fontSize: 18, fontWeight: "bold", color: "#00b4d8" }}>CyberWatch</span>
        </div>
        <div style={{ fontSize: 11, color: "#666", marginTop: 4 }}>Threat Intelligence Platform</div>
      </div>
      {items.map(item => (
        <div key={item.id} onClick={() => setPage(item.id)}
          style={{ display: "flex", alignItems: "center", gap: 12, padding: "12px 20px", cursor: "pointer",
            background: page === item.id ? "#1e3a5f" : "transparent",
            color: page === item.id ? "#00b4d8" : "#888",
            borderLeft: page === item.id ? "3px solid #00b4d8" : "3px solid transparent",
            transition: "all 0.2s" }}>
          {item.icon}
          <span style={{ fontSize: 14 }}>{item.label}</span>
          {page === item.id && <ChevronRight size={14} style={{ marginLeft: "auto" }} />}
        </div>
      ))}
    </div>
  );
}

function Dashboard({ stats, history }) {
  const pieData = [
    { name: "Critical", value: stats.critical },
    { name: "High", value: stats.high },
    { name: "Medium", value: stats.medium },
    { name: "Low", value: stats.low },
  ].filter(d => d.value > 0);

  return (
    <div style={{ padding: 32 }}>
      <h2 style={{ color: "#fff", marginBottom: 24, fontSize: 22 }}>Dashboard Overview</h2>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 16, marginBottom: 32 }}>
        <StatCard icon="🔍" label="Total Analyzed" value={stats.total} color="#00b4d8" />
        <StatCard icon="🚨" label="Critical Threats" value={stats.critical} color="#ff4444" />
        <StatCard icon="⚠️" label="High Risk" value={stats.high} color="#ff8800" />
        <StatCard icon="📋" label="Cases Open" value={stats.cases} color="#a78bfa" />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 24, marginBottom: 32 }}>
        <div style={{ background: "#111827", border: "1px solid #1e3a5f", borderRadius: 12, padding: 24 }}>
          <h3 style={{ color: "#00b4d8", marginBottom: 16, fontSize: 16 }}>Risk Distribution</h3>
          {pieData.length > 0 ? (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={pieData} cx="50%" cy="50%" outerRadius={80} dataKey="value" label={({ name, value }) => `${name}: ${value}`}>
                  {pieData.map((entry, i) => (
                    <Cell key={i} fill={COLORS[entry.name.toLowerCase()]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ background: "#0d1117", border: "1px solid #1e3a5f", borderRadius: 8 }} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div style={{ height: 200, display: "flex", alignItems: "center", justifyContent: "center", color: "#666" }}>No data yet</div>
          )}
        </div>

        <div style={{ background: "#111827", border: "1px solid #1e3a5f", borderRadius: 12, padding: 24 }}>
          <h3 style={{ color: "#00b4d8", marginBottom: 16, fontSize: 16 }}>Recent IOCs</h3>
          {history.length > 0 ? (
            <div style={{ overflowY: "auto", maxHeight: 200 }}>
              {history.slice(0, 5).map((h, i) => (
                <div key={i} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "10px 0", borderBottom: "1px solid #1e3a5f" }}>
                  <div>
                    <div style={{ color: "#fff", fontSize: 13, fontWeight: "bold" }}>{h.ioc}</div>
                    <div style={{ color: "#666", fontSize: 11 }}>{h.type}</div>
                  </div>
                  <span style={{ background: COLORS[h.risk_level], color: "#fff", padding: "2px 10px", borderRadius: 12, fontSize: 11, fontWeight: "bold", textTransform: "uppercase" }}>{h.risk_level}</span>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ height: 200, display: "flex", alignItems: "center", justifyContent: "center", color: "#666" }}>No IOCs analyzed yet</div>
          )}
        </div>
      </div>
    </div>
  );
}

function Analyzer({ onAnalyzed }) {
  const [ioc, setIoc] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const analyze = async () => {
    if (!ioc) return;
    setLoading(true);
    try {
      const r = await axios.post(`${API}/ioc/analyze`, { value: ioc, type: "auto" });
      setResult(r.data);
      onAnalyzed(r.data);
    } catch (e) { console.error(e); }
    setLoading(false);
  };

  const createCase = async () => {
    if (!result) return;
    await axios.post(`${API}/cases/`, {
      title: `Investigation - ${result.ioc}`,
      description: `Risk: ${result.risk_level} | Score: ${result.risk_score}`,
      severity: result.risk_level,
      iocs: [result.ioc]
    });
    alert("Case created!");
  };

  const s = result?.sources || {};
  const rc = result ? COLORS[result.risk_level] : "#00b4d8";

  return (
    <div style={{ padding: 32 }}>
      <h2 style={{ color: "#fff", marginBottom: 24, fontSize: 22 }}>IOC Analyzer</h2>

      <div style={{ background: "#111827", border: "1px solid #1e3a5f", borderRadius: 12, padding: 24, marginBottom: 24 }}>
        <div style={{ display: "flex", gap: 12 }}>
          <input value={ioc} onChange={e => setIoc(e.target.value)} onKeyDown={e => e.key === "Enter" && analyze()}
            placeholder="Enter IP address, domain, hash or URL..."
            style={{ flex: 1, padding: "14px 18px", background: "#0d1117", border: "1px solid #1e3a5f", borderRadius: 8, color: "#e0e0e0", fontSize: 15, outline: "none" }} />
          <button onClick={analyze} disabled={loading || !ioc}
            style={{ padding: "14px 28px", background: loading ? "#333" : "#00b4d8", border: "none", borderRadius: 8, color: "#fff", cursor: loading ? "not-allowed" : "pointer", fontWeight: "bold", fontSize: 15, display: "flex", alignItems: "center", gap: 8 }}>
            <Search size={18} /> {loading ? "Analyzing..." : "Analyze"}
          </button>
        </div>
      </div>

      {result && (
        <div style={{ background: "#111827", border: `2px solid ${rc}`, borderRadius: 12, padding: 24 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
            <div>
              <h3 style={{ color: "#fff", fontSize: 24, margin: 0 }}>{result.ioc}</h3>
              <span style={{ color: "#888", fontSize: 13 }}>Type: {result.type}</span>
            </div>
            <div style={{ textAlign: "center" }}>
              <div style={{ fontSize: 48, fontWeight: "bold", color: rc, lineHeight: 1 }}>{result.risk_score}</div>
              <div style={{ background: rc, color: "#fff", padding: "6px 20px", borderRadius: 20, fontSize: 14, fontWeight: "bold", textTransform: "uppercase", marginTop: 8 }}>{result.risk_level}</div>
            </div>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 16, marginBottom: 20 }}>
            {s.abuseipdb && !s.abuseipdb.error && (
              <div style={{ background: "#0d1117", border: "1px solid #1e3a5f", borderRadius: 10, padding: 16 }}>
                <div style={{ color: "#00b4d8", fontWeight: "bold", marginBottom: 12, fontSize: 14, display: "flex", alignItems: "center", gap: 6 }}>
                  <Activity size={14} /> AbuseIPDB
                </div>
                <div style={{ fontSize: 13, lineHeight: 2.2 }}>
                  <div>Score: <span style={{ color: "#ff4444", fontWeight: "bold", fontSize: 18 }}>{s.abuseipdb.abuse_score}%</span></div>
                  <div>Reports: <span style={{ color: "#ff8800" }}>{s.abuseipdb.total_reports}</span></div>
                  <div>Country: <span style={{ color: "#fff" }}>{s.abuseipdb.country}</span></div>
                  <div style={{ color: "#666", fontSize: 11 }}>{s.abuseipdb.isp}</div>
                </div>
              </div>
            )}
            {s.otx && !s.otx.error && (
              <div style={{ background: "#0d1117", border: "1px solid #f59e0b44", borderRadius: 10, padding: 16 }}>
                <div style={{ color: "#f59e0b", fontWeight: "bold", marginBottom: 12, fontSize: 14 }}>🛸 AlienVault OTX</div>
                <div style={{ fontSize: 13, lineHeight: 2.2 }}>
                  <div>Pulses: <span style={{ color: "#f59e0b", fontWeight: "bold", fontSize: 18 }}>{s.otx.pulse_count}</span></div>
                  <div>Threat Score: <span style={{ color: "#ff8800" }}>{s.otx.threat_score}</span></div>
                </div>
              </div>
            )}
            {s.virustotal && !s.virustotal.error && (
              <div style={{ background: "#0d1117", border: "1px solid #10b98144", borderRadius: 10, padding: 16 }}>
                <div style={{ color: "#10b981", fontWeight: "bold", marginBottom: 12, fontSize: 14 }}>🦠 VirusTotal</div>
                <div style={{ fontSize: 13, lineHeight: 2.2 }}>
                  <div>Malicious: <span style={{ color: "#ff4444", fontWeight: "bold", fontSize: 18 }}>{s.virustotal.malicious}</span></div>
                  <div>Detection: <span style={{ color: "#ff8800" }}>{s.virustotal.detection_rate}</span></div>
                  <div>Engines: <span style={{ color: "#888" }}>{s.virustotal.total_engines}</span></div>
                </div>
              </div>
            )}
          </div>

          {result.mitre_techniques && result.mitre_techniques.length > 0 && (
              <div style={{ background: "#0d1117", border: "1px solid #e11d4844", borderRadius: 10, padding: 20, marginBottom: 16 }}>
                <div style={{ color: "#f43f5e", fontWeight: "bold", marginBottom: 12, fontSize: 14 }}>MITRE ATT&CK Mapping</div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: 8 }}>
                  {result.mitre_techniques.map((t, i) => (
                    <a key={i} href={t.url} target="_blank" rel="noreferrer"
                      style={{ background: "#1a0a0f", border: "1px solid #e11d4833", borderRadius: 8, padding: 12, textDecoration: "none", display: "block" }}>
                      <div style={{ color: "#f43f5e", fontWeight: "bold", fontSize: 12 }}>{t.technique_id}</div>
                      <div style={{ color: "#fff", fontSize: 13, fontWeight: "bold", margin: "4px 0" }}>{t.technique}</div>
                      <div style={{ color: "#f59e0b", fontSize: 11 }}>Tactic: {t.tactic}</div>
                    </a>
                  ))}
                </div>
              </div>
            )}

          {result.ai_analysis && (
            <div style={{ background: "#0d1117", border: "1px solid #7c3aed44", borderRadius: 10, padding: 20, marginBottom: 20 }}>
              <div style={{ color: "#a78bfa", fontWeight: "bold", marginBottom: 12, fontSize: 14 }}>🤖 AI Analysis — Groq / Llama 3.1</div>
              <div style={{ fontSize: 13, lineHeight: 2, whiteSpace: "pre-line", color: "#ccc" }}>{result.ai_analysis}</div>
            </div>
          )}

          <button onClick={createCase}
            style={{ padding: "12px 24px", background: "#1e3a5f", border: "1px solid #00b4d8", borderRadius: 8, color: "#00b4d8", cursor: "pointer", fontWeight: "bold", display: "flex", alignItems: "center", gap: 8 }}>
            <FileText size={16} /> Create Investigation Case
          </button>
        </div>
      )}
    </div>
  );
}

function Cases() {
  const [cases, setCases] = useState([]);
  useEffect(() => {
    axios.get(`${API}/cases/`).then(r => setCases(r.data.cases || [])).catch(() => {});
  }, []);

  return (
    <div style={{ padding: 32 }}>
      <h2 style={{ color: "#fff", marginBottom: 24, fontSize: 22 }}>Investigation Cases</h2>
      {cases.length === 0 ? (
        <div style={{ background: "#111827", border: "1px solid #1e3a5f", borderRadius: 12, padding: 48, textAlign: "center", color: "#666" }}>
          <FileText size={48} style={{ marginBottom: 16, opacity: 0.3 }} />
          <div>No cases yet. Analyze an IOC and create a case.</div>
        </div>
      ) : (
        cases.map(c => (
          <div key={c.id} style={{ background: "#111827", border: "1px solid #1e3a5f", borderRadius: 12, padding: 20, marginBottom: 12, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: "bold", color: "#fff", marginBottom: 4 }}>#{c.id} — {c.title}</div>
              <div style={{ fontSize: 12, color: "#888" }}>{c.description}</div>
              <div style={{ fontSize: 11, color: "#666", marginTop: 4 }}>{c.created_at}</div>
            </div>
            <span style={{ background: COLORS[c.severity] || "#666", color: "#fff", padding: "6px 16px", borderRadius: 20, fontSize: 12, fontWeight: "bold", textTransform: "uppercase" }}>{c.severity}</span>
          </div>
        ))
      )}
    </div>
  );
}

function LiveAlerts({ alerts }) {
  return (
    <div style={{ padding: 32 }}>
      <h2 style={{ color: "#fff", marginBottom: 24, fontSize: 22 }}>Live Alerts</h2>
      {alerts.length === 0 ? (
        <div style={{ background: "#111827", border: "1px solid #1e3a5f", borderRadius: 12, padding: 48, textAlign: "center", color: "#666" }}>
          <AlertTriangle size={48} style={{ marginBottom: 16, opacity: 0.3 }} />
          <div>No alerts yet. Analyze a high-risk IOC to trigger an alert.</div>
        </div>
      ) : (
        alerts.map((a, i) => (
          <div key={i} style={{ background: "#111827", border: `1px solid ${COLORS[a.risk_level]}44`, borderRadius: 12, padding: 20, marginBottom: 12, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div style={{ fontWeight: "bold", color: "#fff", marginBottom: 4 }}>{a.ioc}</div>
              <div style={{ fontSize: 12, color: "#888" }}>{a.alert_type} • {new Date(a.timestamp).toLocaleTimeString()}</div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
              <span style={{ fontSize: 20, fontWeight: "bold", color: COLORS[a.risk_level] }}>{a.risk_score}</span>
              <span style={{ background: COLORS[a.risk_level], color: "#fff", padding: "6px 16px", borderRadius: 20, fontSize: 12, fontWeight: "bold", textTransform: "uppercase" }}>{a.risk_level}</span>
            </div>
          </div>
        ))
      )}
    </div>
  );
}

export default function App() {
  const [page, setPage] = useState("dashboard");
  const [history, setHistory] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({ total: 0, critical: 0, high: 0, medium: 0, low: 0, cases: 0 });

  useEffect(() => {
    axios.get(`${API}/cases/`).then(r => {
      setStats(s => ({ ...s, cases: r.data.cases?.length || 0 }));
    }).catch(() => {});
  }, [page]);

  const onAnalyzed = (result) => {
    setHistory(prev => [result, ...prev].slice(0, 20));
    setStats(s => ({
      ...s,
      total: s.total + 1,
      [result.risk_level]: s[result.risk_level] + 1
    }));
    if (result.risk_score >= 25) {
      setAlerts(prev => [{
        ioc: result.ioc,
        risk_level: result.risk_level,
        risk_score: result.risk_score,
        alert_type: "IOC_DETECTED",
        timestamp: new Date().toISOString()
      }, ...prev].slice(0, 20));
    }
  };

  return (
    <div style={{ display: "flex", background: "#0a0e1a", minHeight: "100vh", color: "#e0e0e0", fontFamily: "system-ui, monospace" }}>
      <Sidebar page={page} setPage={setPage} />
      <div style={{ flex: 1, overflowY: "auto" }}>
        {page === "dashboard" && <Dashboard stats={stats} history={history} />}
        {page === "analyzer" && <Analyzer onAnalyzed={onAnalyzed} />}
        {page === "cases" && <Cases />}
        {page === "alerts" && <LiveAlerts alerts={alerts} />}
      </div>
    </div>
  );
}