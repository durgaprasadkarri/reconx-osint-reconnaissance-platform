"use client";

import { Fragment, useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename } from "@/lib/client";

type Finding = { id: string; title: string; severity: "Critical" | "High" | "Medium" | "Low" | "Informational"; category: string; evidence: string; explanation: string; remediation: string };
type ExposureData = { target: string; findings: Finding[]; counts: Record<string, number>; riskScore: number; riskLevel: string; recommendations: string[]; analyzedAt: string };

export default function ExposurePage() {
  const [target, setTarget] = useState("");
  const [data, setData] = useState<ExposureData | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [sevFilter, setSevFilter] = useState("All");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ exposure analyzer ready — correlates DNS + TLS + HTTP + CT signals", cls: "t-dim" }]);
  const abortRef = useRef<AbortController | null>(null);
  function push(t: string, c?: string) { setLines((p) => [...p.slice(-220), { text: t, cls: c }]); }

  async function analyze() {
    const t = target.trim();
    if (!t) { setErr("Enter a domain"); return; }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErr(null);
    push("$ exposure-analyze --target " + t, "t-green");
    push("$ collecting signals: dns • tls • http • ct…", "t-blue");
    try {
      const r = await apiPost<ExposureData>("/api/exposure/analyze", { target: t }, ctrl.signal);
      if (!r.ok || !r.data) { setErr(r.error || "Analysis failed"); push("$ [!] " + (r.error || "failed"), "t-red"); return; }
      setData(r.data);
      push("$ [+] " + r.data.findings.length + " findings • risk " + r.data.riskScore + "/100 (" + r.data.riskLevel + ")", "t-purple");
      (["Critical", "High", "Medium", "Low", "Informational"] as const).forEach((s) => {
        const c = r.data!.counts[s] || 0;
        if (c > 0) push("    " + s + ": " + c, s === "Critical" ? "t-red" : s === "High" ? "t-amber" : "t-dim");
      });
      if (r.warnings?.length) push("$ [!] collection gaps: " + r.warnings.join(" | ").slice(0, 280), "t-amber");
      pushHistory({ id: String(Date.now()) + "-exposure", target: t, scanType: "exposure", label: "Exposure Analysis", status: "completed", findings: r.data.findings.filter((f) => f.severity !== "Informational").length, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data });
    } catch (e) {
      if (e instanceof Error && e.name === "AbortError") push("$ cancelled", "t-amber");
      else { const m = e instanceof Error ? e.message : "failed"; setErr(m); push("$ [!] " + m, "t-red"); }
    } finally {
      setLoading(false);
    }
  }

  const findings = data?.findings || [];
  const shown = findings.filter((f) => (sevFilter === "All" || f.severity === sevFilter) && (!filter || (f.title + " " + f.category + " " + f.evidence).toLowerCase().includes(filter.toLowerCase())));

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Security Exposure Analyzer</h1>
          <p className="rx-page-sub">Correlates collected reconnaissance into defensive findings — missing headers, certificate health, DNS posture, information disclosure, and attack-surface notes. Observations only; nothing is labeled &quot;exploitable&quot; without verification.</p>
        </div>
      </div>
      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 260px" }} placeholder="example.com" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") analyze(); }} />
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={analyze}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-shield-halved" />} Analyze Exposure</button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadJson(safeFilename(data.target, "exposure"), data); }}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadCsv(safeFilename(data.target, "exposure"), shown as unknown as Array<Record<string, unknown>>); }}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) copyText(JSON.stringify(data, null, 2)); }}><i className="fa-solid fa-copy" /> Copy</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => window.print()}><i className="fa-solid fa-print" /> Print / PDF</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "65%" }} /></div><div style={{ fontSize: 12, color: "var(--rx-muted)", marginTop: 6 }}>Gathering live signals and correlating findings…</div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — exposure correlator" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Risk Summary</h3>{data ? <span className={`rx-badge ${data.riskLevel === "High" ? "rx-badge-red" : data.riskLevel === "Medium" ? "rx-badge-amber" : "rx-badge-green"}`}>{data.riskLevel} risk</span> : <span className="rx-badge rx-badge-gray">idle</span>}</div>
          {!data ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Run an analysis to compute risk.</div> : (
            <>
              <div style={{ display: "flex", alignItems: "baseline", gap: 12 }}>
                <span style={{ fontSize: 44, fontWeight: 900 }}>{data.riskScore}</span>
                <span style={{ color: "var(--rx-muted)" }}>/ 100</span>
              </div>
              <div className="rx-progress" style={{ marginTop: 8 }}><div style={{ width: data.riskScore + "%" }} /></div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 12 }}>
                {(["Critical", "High", "Medium", "Low", "Informational"] as const).map((s) => (
                  <span key={s} className="rx-badge rx-badge-gray"><span className={`rx-sev rx-sev-${s}`} style={{ fontSize: 11 }}>{s}</span>: {data.counts[s] || 0}</span>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {data ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Findings ({shown.length} / {findings.length})</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <select className="rx-select" style={{ maxWidth: 160 }} value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
                {["All", "Critical", "High", "Medium", "Low", "Informational"].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <input className="rx-input" style={{ maxWidth: 220 }} placeholder="Search findings…" value={filter} onChange={(e) => setFilter(e.target.value)} />
            </div>
          </div>
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Category</th><th></th></tr></thead>
              <tbody>
                {shown.map((f) => (
                  <Fragment key={f.id}>
                    <tr>
                      <td className="rx-mono">{f.id}</td>
                      <td><strong>{f.title}</strong><div style={{ color: "var(--rx-muted)", fontSize: 12, marginTop: 4 }} className="rx-mono">{f.evidence.slice(0, 140)}</div></td>
                      <td><span className={`rx-sev rx-sev-${f.severity}`}>{f.severity}</span></td>
                      <td><span className="rx-badge rx-badge-blue">{f.category}</span></td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => setExpanded(expanded === f.id ? null : f.id)}>{expanded === f.id ? "Hide" : "View Details"}</button>
                      </td>
                    </tr>
                    {expanded === f.id ? (
                      <tr key={f.id + "-d"}>
                        <td colSpan={5} style={{ background: "rgba(56,189,248,0.04)" }}>
                          <div style={{ display: "grid", gap: 8, fontSize: 13 }}>
                            <div><strong style={{ color: "var(--rx-blue)" }}>Evidence: </strong><span className="rx-mono">{f.evidence}</span></div>
                            <div><strong style={{ color: "var(--rx-purple)" }}>Risk explanation: </strong>{f.explanation}</div>
                            <div><strong style={{ color: "#6ee7b7" }}>Remediation: </strong>{f.remediation}</div>
                            <div><button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => copyText(f.id + " " + f.title + " [" + f.severity + "]\nEvidence: " + f.evidence + "\n" + f.explanation + "\nFix: " + f.remediation)}>Copy Finding</button></div>
                          </div>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
          {data.recommendations.length > 0 ? (
            <div style={{ marginTop: 14 }}>
              <h4 style={{ margin: "0 0 8px", fontSize: 13 }}>Prioritized Recommendations</h4>
              <ol style={{ margin: 0, paddingLeft: 20, fontSize: 13, color: "#cbd5e1", lineHeight: 1.7 }}>
                {data.recommendations.slice(0, 10).map((r, i) => <li key={i}>{r}</li>)}
              </ol>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
