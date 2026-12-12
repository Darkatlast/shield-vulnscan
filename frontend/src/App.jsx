import { useEffect, useState, useCallback } from "react";
import { api } from "./api";
import "./index.css";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const TOOLS = ["nmap", "nuclei", "zap"];
const TOOL_LABEL = { nmap: "Nmap", nuclei: "Nuclei", zap: "ZAP" };

function Badge({ level }) {
  return <span className={`badge ${level}`}>{level}</span>;
}

function TargetForm({ onAdded, setError }) {
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [authorised, setAuthorised] = useState(false);

  async function submit(e) {
    e.preventDefault();
    try {
      await api.addTarget({ name, address, authorised });
      setName(""); setAddress(""); setAuthorised(false);
      onAdded();
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <form onSubmit={submit} className="card">
      <h3>Add target</h3>
      <input placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} required />
      <input placeholder="Address (host, host:port or URL)" value={address}
             onChange={(e) => setAddress(e.target.value)} required />
      <label className="check">
        <input type="checkbox" checked={authorised} onChange={(e) => setAuthorised(e.target.checked)} />
        I am authorised to scan this target
      </label>
      <button type="submit">Add</button>
    </form>
  );
}

function Summary({ summary }) {
  if (!summary) return null;
  return (
    <div className="card">
      <div className="summary-head">
        <div className="score">
          <div className="score-num">{summary.overall_score}<small>/10</small></div>
          <div className="score-label">Overall risk <Badge level={summary.overall_rating} /></div>
        </div>
        <span className="muted">{summary.total} raw findings</span>
      </div>
      <div className="counts">
        {SEVERITIES.map((s) => (
          <div key={s} className={`count ${s}`}>
            <div className="num">{summary.by_severity[s] ?? 0}</div>
            <div className="count-label">{s}</div>
          </div>
        ))}
      </div>
      <h4>Top issues</h4>
      {summary.top_issues.length === 0 ? (
        <p className="muted">No completed scans yet.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Issue</th><th>Severity</th><th>Score</th><th>Source</th><th>Found</th></tr>
          </thead>
          <tbody>
            {summary.top_issues.map((g, i) => (
              <tr key={i} title={g.remediation}>
                <td>{g.title}</td>
                <td><Badge level={g.severity} /></td>
                <td>{g.score}</td>
                <td>{g.source}</td>
                <td>{g.instances}x</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function ScanList({ scans }) {
  return (
    <div className="card">
      <h3>Scans</h3>
      <table>
        <thead>
          <tr><th>#</th><th>Tool</th><th>Status</th><th>Started</th><th>Findings</th></tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id}>
              <td>{s.id}</td>
              <td>{TOOL_LABEL[s.tool] ?? s.tool}</td>
              <td><span className={`status ${s.status}`}>{s.status}</span></td>
              <td>{s.started_at ? s.started_at.replace("T", " ").slice(0, 19) : "-"}</td>
              <td>{s.findings}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {scans.length === 0 && <p className="muted">No scans yet. Run one above.</p>}
    </div>
  );
}

function Schedules({ target, setError }) {
  const [items, setItems] = useState([]);
  const [tool, setTool] = useState("nmap");
  const [minutes, setMinutes] = useState(1440);

  const load = useCallback(() => api.schedules().then(setItems).catch(() => {}), []);
  useEffect(() => { load(); }, [load]);

  async function add() {
    try {
      await api.addSchedule({ target_id: target.id, tool, interval_minutes: Number(minutes) });
      load();
    } catch (err) { setError(err.message); }
  }

  return (
    <div className="card">
      <h3>Scheduled scans</h3>
      <div className="row">
        <select value={tool} onChange={(e) => setTool(e.target.value)}>
          {TOOLS.map((t) => <option key={t}>{t}</option>)}
        </select>
        <span>every</span>
        <input type="number" min="1" value={minutes} style={{ width: 90 }}
               onChange={(e) => setMinutes(e.target.value)} />
        <span>minutes</span>
        <button onClick={add}>Schedule</button>
      </div>
      <ul>
        {items.filter((s) => s.target === target.name).map((s) => (
          <li key={s.id}>
            {s.tool} every {s.interval_minutes} min{" "}
            <button className="link" onClick={() => api.deleteSchedule(s.id).then(load)}>remove</button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function App() {
  const [targets, setTargets] = useState([]);
  const [selected, setSelected] = useState(null);
  const [scans, setScans] = useState([]);
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState("");

  const loadTargets = useCallback(async () => {
    try {
      const t = await api.targets();
      setTargets(t);
      setSelected((cur) => cur ?? (t[0]?.id ?? null));
    } catch (err) { setError(err.message); }
  }, []);

  const refresh = useCallback(async () => {
    if (!selected) return;
    try {
      const [s, sum] = await Promise.all([api.scans(selected), api.summary(selected)]);
      setScans(s);
      setSummary(sum);
    } catch (err) { setError(err.message); }
  }, [selected]);

  useEffect(() => { loadTargets(); }, [loadTargets]);
  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);   // poll while scans run
    return () => clearInterval(timer);
  }, [refresh]);

  async function start(tool) {
    setError("");
    try { await api.startScan(selected, tool); refresh(); }
    catch (err) { setError(err.message); }
  }

  const target = targets.find((t) => t.id === selected);

  return (
    <div className="app">
      <header>
        <div className="brand">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor"
               strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z" />
          </svg>
          <h1>Shield VulnScan</h1>
        </div>
        <span className="pill">Authorised targets only</span>
      </header>

      {error && <div className="error" onClick={() => setError("")}>{error} (click to dismiss)</div>}

      <div className="layout">
        <aside>
          <TargetForm onAdded={loadTargets} setError={setError} />
          <div className="card">
            <h3>Targets</h3>
            {targets.map((t) => (
              <div key={t.id} className={`target ${t.id === selected ? "active" : ""}`}
                   onClick={() => setSelected(t.id)}>
                <span className="target-name">{t.name}</span>
                <span className="target-addr">{t.address}</span>
              </div>
            ))}
          </div>
        </aside>

        <main>
          {!target ? (
            <div className="empty">No target selected. Add one on the left to begin.</div>
          ) : (
            <>
              <div className="card">
                <h3>{target.name} <span className="muted">{target.address}</span></h3>
                <div className="row">
                  {TOOLS.map((t) => (
                    <button key={t} onClick={() => start(t)}>Run {TOOL_LABEL[t]}</button>
                  ))}
                  <a className="button secondary" href={api.reportUrl(target.id)}>Download PDF report</a>
                </div>
              </div>
              <Summary summary={summary} />
              <ScanList scans={scans} />
              <Schedules target={target} setError={setError} />
            </>
          )}
        </main>
      </div>
    </div>
  );
}
