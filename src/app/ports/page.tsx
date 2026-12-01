"use client";

import { useEffect, useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiGet, apiPost, copyText, downloadCsv, downloadJson, getUsername, pushHistory, safeFilename } from "@/lib/client";

interface PortRow { port: number; protocol: string; status: string; service: string | null; banner: string | null; latencyMs: number }
interface JobState { id: string; target: string; resolvedIp: string | null; status: string; total: number; completed: number; progress: number; openCount: number; results: PortRow[]; startedAt: string; finishedAt: string | null; error: string | null }

const PROFILES = [
  { id: "quick", label: "Quick (17 ports)" },
  { id: "common", label: "Common (33 ports)" },
  { id: "web", label: "Web (14 ports)" },
  { id: "database", label: "Databases (11 ports)" },
];

export default function PortsPage() {
  const [target, setTarget] = useState("127.0.0.1");
  const [profile, setProfile] = useState("quick");
  const [customPorts, setCustomPorts] = useState("");
  const [useCustom, setUseCustom] = useState(false);
  const [job, setJob] = useState<JobState | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [lines, setLines] = useState<TermLine[]>([
    { text: "$ port scanner ready — LAB ONLY (localhost + private ranges + AUTHORIZED_SCAN_TARGETS)", cls: "t-amber" },
    { text: "$ public targets are refused by policy", cls: "t-dim" },
  ]);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  function push(t: string, c?: string) {
    setLines((p) => [...p.slice(-250), { text: t, cls: c }]);
  }

  function stopPolling() {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }

  useEffect(() => () => stopPolling(), []);

  async function poll(jobId: string) {
    const r = await apiGet<JobState>("/api/ports/scan?jobId=" + encodeURIComponent(jobId));
    if (!r.ok || !r.data) {
      setErr(r.error || "Failed to poll job");
      stopPolling();
      return;
    }
    setJob(r.data);
    if (r.data.status === "completed" || r.data.status === "cancelled" || r.data.status === "failed") {
      stopPolling();
      if (r.data.status === "completed" || r.data.status === "cancelled") {
        pushHistory({ id: r.data.id, target: r.data.target, scanType: "ports", label: "Port Scan (lab)", status: r.data.status, findings: r.data.openCount, createdAt: new Date().toISOString(), scanId: null, result: r.data, username: getUsername() || "anonymous" });
      }
      if (r.data.status === "completed") {
        push("$ [+] scan complete: " + r.data.openCount + " open / " + r.data.total + " probed", "t-green");
        r.data.results.filter((x) => x.status === "open").forEach((x) => push("    open  tcp/" + x.port + "  " + (x.service || "unknown") + (x.banner ? "  [" + x.banner.slice(0, 60) + "]" : ""), "t-blue"));
      } else if (r.data.status === "cancelled") {
        push("$ [!] scan cancelled — partial results kept", "t-amber");
      } else {
        push("$ [!] scan failed: " + (r.data.error || "unknown"), "t-red");
      }
    }
  }

  async function start() {
    const t = target.trim();
    if (!t) {
      setErr("Enter a lab target (e.g. 127.0.0.1)");
      return;
    }
    stopPolling();
    setErr(null);
    setJob(null);
    push("$ port-scan --user " + (getUsername() || "anonymous") + " --target " + t + (useCustom ? " --ports " + (customPorts || "?") : " --profile " + profile), "t-green");
    const body: Record<string, unknown> = { target: t };
    if (useCustom) body.ports = customPorts;
    else body.profile = profile;
    const r = await apiPost<{ jobId: string; total: number; resolvedIp: string; reason: string }>("/api/ports/scan", body);
    if (!r.ok || !r.data) {
      setErr(r.error || "Scan rejected");
      push("$ [!] " + (r.error || "rejected"), "t-red");
      return;
    }
    push("$ policy: " + r.data.reason, "t-purple");
    push("$ job " + r.data.jobId + " probing " + r.data.total + " ports on " + (r.data.resolvedIp || t) + "…", "t-blue");
    pollRef.current = setInterval(() => poll(r.data!.jobId), 900);
    poll(r.data.jobId);
  }

  async function stop() {
    if (!job) return;
    await apiPost("/api/ports/stop", { jobId: job.id });
    push("$ stop requested…", "t-amber");
    poll(job.id);
  }

  function clearAll() {
    stopPolling();
    setJob(null);
    setErr(null);
    setFilter("");
    push("$ results cleared", "t-dim");
  }

  const scanning = job !== null && (job.status === "queued" || job.status === "running");
  const rows = job?.results || [];
  const filtered = filter ? rows.filter((r) => String(r.port).includes(filter) || (r.service || "").toLowerCase().includes(filter.toLowerCase()) || r.status.includes(filter.toLowerCase())) : rows;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Port &amp; Service Scanner</h1>
          <p className="rx-page-sub">TCP connect scanner restricted to localhost, private lab ranges, and explicitly authorized targets. Public scanning is refused. Max 100 ports per scan.</p>
        </div>
      </div>

      <div className="rx-alert rx-alert-warn" style={{ marginBottom: 16 }}>
        <i className="fa-solid fa-shield-halved" /> <strong>Safe-use policy:</strong> only scan systems you own or are explicitly authorized to test. Allowed: <span className="rx-mono">localhost, 127.0.0.0/8, 10/8, 172.16/12, 192.168/16, fc00::/7</span> plus <span className="rx-mono">AUTHORIZED_SCAN_TARGETS</span>. All other targets are rejected server-side.
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(200px,1fr))", gap: 10 }}>
          <input className="rx-input" placeholder="127.0.0.1" value={target} onChange={(e) => setTarget(e.target.value)} />
          <select className="rx-select" value={profile} onChange={(e) => { setProfile(e.target.value); setUseCustom(false); }}>
            {PROFILES.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
          <input className="rx-input" placeholder="Custom: 80,443,8000-8010 (max 100)" value={customPorts} onChange={(e) => { setCustomPorts(e.target.value); setUseCustom(e.target.value.trim().length > 0); }} />
        </div>
        <div className="rx-btn-row" style={{ marginTop: 12 }}>
          <button className="rx-btn rx-btn-primary" disabled={scanning} onClick={start}><i className="fa-solid fa-play" /> Start Port Scan</button>
          <button className="rx-btn rx-btn-danger" disabled={!scanning} onClick={stop}><i className="fa-solid fa-stop" /> Stop Scan</button>
          <button className="rx-btn rx-btn-ghost" onClick={clearAll}><i className="fa-solid fa-broom" /> Clear Results</button>
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={rows.length === 0} onClick={() => job && downloadJson(safeFilename(job.target, "ports"), job)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={rows.length === 0} onClick={() => job && downloadCsv(safeFilename(job.target, "ports"), rows as unknown as Array<Record<string, unknown>>)}><i className="fa-solid fa-file-csv" /> Export CSV</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {job ? (
          <div style={{ marginTop: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "var(--rx-muted)", marginBottom: 6 }}>
              <span>{job.status === "running" || job.status === "queued" ? "Scanning " + job.completed + "/" + job.total + "…" : job.status + " — " + job.openCount + " open / " + job.total}</span>
              <span>{job.progress}%</span>
            </div>
            <div className="rx-progress"><div style={{ width: job.progress + "%" }} /></div>
          </div>
        ) : null}
      </div>

      <div style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — port scanner (lab only)" />
      </div>

      {job ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Results — {job.target} ({filtered.length} shown, {job.openCount} open)</h3>
            <input className="rx-input" style={{ maxWidth: 240 }} placeholder="Filter port/service…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>Port</th><th>Proto</th><th>Status</th><th>Service</th><th>Banner</th><th>Latency</th><th></th></tr></thead>
              <tbody>
                {filtered.map((r) => (
                  <tr key={r.port}>
                    <td className="rx-mono"><strong>{r.port}</strong></td>
                    <td>{r.protocol}</td>
                    <td>{r.status === "open" ? <span className="rx-badge rx-badge-green">open</span> : r.status === "filtered" ? <span className="rx-badge rx-badge-amber">filtered</span> : <span className="rx-badge rx-badge-gray">closed</span>}</td>
                    <td>{r.service || "-"}</td>
                    <td className="rx-mono" style={{ fontSize: 11, maxWidth: 320 }}>{r.banner || "-"}</td>
                    <td style={{ color: "var(--rx-muted)" }}>{r.latencyMs}ms</td>
                    <td><button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => copyText(r.port + "/tcp " + r.status + " " + (r.service || ""))}>Copy</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </div>
  );
}
