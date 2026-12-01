"use client";

import { useEffect, useState } from "react";
import { apiGet, downloadCsv, downloadJson, getUsername, loadHistory, toCsv } from "@/lib/client";
import type { HistoryEntry } from "@/lib/client";

interface ServerScan { id: number; target: string; username?: string; scanType: string; status: string; findings: number; createdAt: string }

export default function ReportsPage() {
  const [local, setLocal] = useState<HistoryEntry[]>([]);
  const [server, setServer] = useState<ServerScan[]>([]);
  const [selectedLocal, setSelectedLocal] = useState<string[]>([]);
  const [report, setReport] = useState<unknown>(null);
  const [reportTitle, setReportTitle] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLocal(loadHistory());
    apiGet<ServerScan[]>("/api/scans?limit=50").then((r) => {
      if (r.ok && r.data) setServer(r.data);
    });
  }, []);

  function toggle(id: string) {
    setSelectedLocal((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  async function buildLocalReport() {
    const picks = local.filter((e) => selectedLocal.includes(e.id));
    if (picks.length === 0) return;
    setLoading(true);
    const target = picks[0]?.target || "multi-target";
    const sections: Record<string, unknown> = {};
    for (const p of picks) {
      sections[p.scanType + " :: " + p.label + " :: " + p.target] = p.result;
    }
    // Aggregate counts
    let subdomains = 0, ips = 0, emails = 0;
    let findings: Array<{ severity: string }> = [];
    for (const p of picks) {
      const r = p.result as Record<string, unknown> | null;
      if (!r || typeof r !== "object") continue;
      if (typeof r["count"] === "number" && (p.scanType === "subdomains")) subdomains += r["count"] as number;
      if (typeof r["count"] === "number" && p.scanType === "email") emails += r["count"] as number;
      if (Array.isArray(r["ips"])) ips += (r["ips"] as unknown[]).length;
      if (Array.isArray(r["findings"])) findings = findings.concat(r["findings"] as Array<{ severity: string }>);
      const exp = r["exposure"] as { findings?: Array<{ severity: string }> } | undefined;
      if (exp?.findings) findings = findings.concat(exp.findings);
    }
    const counts: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
    findings.forEach((f) => { if (f.severity in counts) counts[f.severity] += 1; });
    const doc = {
      title: "ReconX Reconnaissance Report",
      generatedAt: new Date().toISOString(),
      generatedBy: getUsername() || "anonymous",
      targets: [...new Set(picks.map((p) => p.target))],
      primaryTarget: target,
      scanSummary: picks.map((p) => ({ target: p.target, username: p.username || "anonymous", type: p.scanType, label: p.label, date: p.createdAt, status: p.status, findings: p.findings })),
      totals: { scans: picks.length, subdomains, ips, emails, findings: findings.length, bySeverity: counts },
      sections,
      methodology: "Defensive OSINT only: DNS-over-HTTPS, RDAP, Certificate Transparency (crt.sh), TLS handshake inspection, passive HTTP analysis, and public website harvesting. No brute-force, no credential attacks, no exploitation. Findings are observations requiring verification before any exploitability claim.",
      disclaimer: "This report reflects publicly available information at collection time. Absence of a finding does not prove absence of risk.",
    };
    setReport(doc);
    setReportTitle(target);
    setLoading(false);
  }

  async function loadServerScan(id: number, target: string) {
    setLoading(true);
    const r = await apiGet<{ result: unknown; summary: unknown; scanType: string; status: string; createdAt: string; username?: string }>(`/api/scans/${id}`);
    setLoading(false);
    if (r.ok && r.data) {
      setReport({ title: "ReconX Scan Report", scanId: id, target, generatedBy: getUsername() || "anonymous", scannedBy: (r.data as { username?: string }).username || "anonymous", scanType: r.data.scanType, status: r.data.status, createdAt: r.data.createdAt, summary: r.data.summary, data: r.data.result, generatedAt: new Date().toISOString() });
      setReportTitle(target + "-" + id);
    }
  }

  function exportReportCsv() {
    if (!report || typeof report !== "object") return;
    const doc = report as Record<string, unknown>;
    const rows: Array<Record<string, unknown>> = [];
    const summary = doc["scanSummary"] as Array<Record<string, unknown>> | undefined;
    if (summary) {
      summary.forEach((s) => rows.push({ section: "scan", ...s }));
    }
    const totals = doc["totals"] as Record<string, unknown> | undefined;
    if (totals) rows.push({ section: "totals", ...totals, bySeverity: JSON.stringify(totals["bySeverity"]) });
    const data = doc["data"] as Record<string, unknown> | undefined;
    if (data?.["findings"] && Array.isArray(data["findings"])) {
      (data["findings"] as Array<Record<string, unknown>>).forEach((f) => rows.push({ section: "finding", id: f["id"], title: f["title"], severity: f["severity"], category: f["category"], evidence: f["evidence"] }));
    }
    // sections may hold exposure findings
    const sections = doc["sections"] as Record<string, unknown> | undefined;
    if (sections) {
      for (const [name, val] of Object.entries(sections)) {
        const v = val as Record<string, unknown>;
        if (v && Array.isArray(v["findings"])) {
          (v["findings"] as Array<Record<string, unknown>>).forEach((f) => rows.push({ section: "finding:" + name.slice(0, 40), id: f["id"], title: f["title"], severity: f["severity"], category: f["category"] }));
        }
      }
    }
    if (rows.length === 0) rows.push({ note: "No tabular rows — export JSON for full fidelity", title: String(doc["title"] || "report") });
    downloadCsv("reconx-report-" + (reportTitle || "scan"), rows);
  }

  function csvPreview(): string {
    if (!report) return "";
    return toCsv([{ report: reportTitle }]).slice(0, 50);
  }
  void csvPreview;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Reports</h1>
          <p className="rx-page-sub">Assemble professional reconnaissance reports from collected scan data. Combine local history entries or load any server-side scan. Export JSON, CSV, or print to PDF.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" disabled={!report} onClick={() => downloadJson("reconx-report-" + (reportTitle || "scan"), report)}><i className="fa-solid fa-download" /> JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!report} onClick={exportReportCsv}><i className="fa-solid fa-file-csv" /> CSV</button>
          <button className="rx-btn rx-btn-purple" disabled={!report} onClick={() => window.print()}><i className="fa-solid fa-print" /> Print / PDF</button>
        </div>
      </div>

      <div className="rx-two-col rx-no-print" style={{ marginBottom: 16 }}>
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Local History ({local.length})</h3>
            <button className="rx-btn rx-btn-primary" style={{ padding: "6px 14px", fontSize: 12 }} disabled={selectedLocal.length === 0 || loading} onClick={buildLocalReport}>
              {loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-file-lines" />} Build Report ({selectedLocal.length})
            </button>
          </div>
          {local.length === 0 ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No local scans yet.</div> : (
            <div style={{ maxHeight: 320, overflowY: "auto", display: "flex", flexDirection: "column", gap: 8 }}>
              {local.map((e) => (
                <label key={e.id} style={{ display: "flex", gap: 10, alignItems: "flex-start", padding: 10, border: "1px solid var(--rx-border)", borderRadius: 10, cursor: "pointer", background: selectedLocal.includes(e.id) ? "rgba(56,189,248,0.08)" : "transparent" }}>
                  <input type="checkbox" checked={selectedLocal.includes(e.id)} onChange={() => toggle(e.id)} style={{ marginTop: 4 }} />
                  <span>
                    <strong className="rx-mono" style={{ fontSize: 13 }}>{e.target}</strong> <span className="rx-badge rx-badge-purple" style={{ marginLeft: 6 }}>{e.scanType}</span>
                    <br /><span style={{ fontSize: 12, color: "var(--rx-muted)" }}>{e.label} • {new Date(e.createdAt).toLocaleString()} • {e.findings} findings</span>
                  </span>
                </label>
              ))}
            </div>
          )}
        </div>
        <div className="rx-card">
          <div className="rx-card-title"><h3>Server Scans ({server.length})</h3></div>
          {server.length === 0 ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No server scans recorded yet.</div> : (
            <div style={{ maxHeight: 320, overflowY: "auto" }}>
              <div className="rx-table-wrap">
                <table className="rx-table">
                  <thead><tr><th>ID</th><th>Target</th><th>User</th><th>Type</th><th></th></tr></thead>
                  <tbody>
                    {server.map((s) => (
                      <tr key={s.id}>
                        <td className="rx-mono">#{s.id}</td>
                        <td className="rx-mono">{s.target}</td>
                        <td style={{ fontSize: 12 }}>{s.username || "anonymous"}</td>
                        <td><span className="rx-badge rx-badge-blue">{s.scanType}</span></td>
                        <td><button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => loadServerScan(s.id, s.target)}>Load</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>

      {!report ? (
        <div className="rx-card"><div style={{ color: "var(--rx-muted)" }}>Select history entries and build a report, or load a server scan — the printable report renders here with target info, scan summary, assets, DNS, subdomains, IP intel, TLS, technology, findings, risk summary, and recommendations.</div></div>
      ) : (
        <div id="reconx-report">
          <ReportView doc={report} />
        </div>
      )}
    </div>
  );
}

function ReportView({ doc }: { doc: unknown }) {
  const d = doc as Record<string, unknown>;
  const summary = (d["scanSummary"] as Array<{ target: string; username?: string; type: string; label: string; date: string; status: string; findings: number }>) || [];
  const totals = d["totals"] as { scans: number; subdomains: number; ips: number; emails: number; findings: number; bySeverity: Record<string, number> } | undefined;
  const sections = (d["sections"] as Record<string, unknown>) || {};
  const single = d["data"] as Record<string, unknown> | undefined;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="rx-card">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
          <div>
            <div style={{ fontSize: 12, letterSpacing: "0.14em", color: "var(--rx-blue)", fontWeight: 800 }}>RECONX • DEFENSIVE OSINT</div>
            <h2 style={{ margin: "6px 0", fontSize: 24 }}>{String(d["title"] || "Reconnaissance Report")}</h2>
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Generated {d["generatedAt"] ? new Date(String(d["generatedAt"])).toLocaleString() : ""} • Generated by <strong>{String(d["generatedBy"] || "anonymous")}</strong>{d["scannedBy"] ? <> • Scanned by <strong>{String(d["scannedBy"])}</strong></> : null} • Targets: {((d["targets"] as string[]) || [String(d["target"] || d["primaryTarget"] || "-")]).join(", ")}</div>
          </div>
          {totals ? (
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
              {[["Scans", totals.scans], ["Subdomains", totals.subdomains], ["IPs", totals.ips], ["Emails", totals.emails], ["Findings", totals.findings]].map(([k, v]) => (
                <div key={String(k)} style={{ textAlign: "center", padding: "8px 16px", border: "1px solid var(--rx-border)", borderRadius: 10 }}>
                  <div style={{ fontSize: 20, fontWeight: 800 }}>{String(v)}</div>
                  <div style={{ fontSize: 11, color: "var(--rx-muted)" }}>{String(k)}</div>
                </div>
              ))}
            </div>
          ) : null}
        </div>
        {totals?.bySeverity ? (
          <div style={{ display: "flex", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
            {Object.entries(totals.bySeverity).map(([sev, n]) => (
              <span key={sev} className="rx-badge rx-badge-gray"><span className={`rx-sev rx-sev-${sev}`} style={{ fontSize: 11 }}>{sev}</span>: {n}</span>
            ))}
          </div>
        ) : null}
      </div>

      {summary.length > 0 ? (
        <div className="rx-card">
          <div className="rx-card-title"><h3>Scan Summary</h3></div>
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>Target</th><th>Username</th><th>Type</th><th>Date</th><th>Status</th><th>Findings</th></tr></thead>
              <tbody>
                {summary.map((s, i) => (
                  <tr key={i}><td className="rx-mono">{s.target}</td><td>{s.username || "anonymous"}</td><td>{s.type} — {s.label}</td><td>{new Date(s.date).toLocaleString()}</td><td>{s.status}</td><td>{s.findings}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {single ? (
        <div className="rx-card">
          <div className="rx-card-title"><h3>Scan Data — {(d["scanType"] as string) || ""} #{String(d["scanId"] || "")}</h3></div>
          <div className="rx-code">{JSON.stringify(single, null, 2).slice(0, 15000)}</div>
        </div>
      ) : null}

      {Object.entries(sections).map(([name, val]) => (
        <div key={name} className="rx-card">
          <div className="rx-card-title"><h3 style={{ fontSize: 13 }}>{name}</h3></div>
          <SectionPreview value={val} />
        </div>
      ))}

      <div className="rx-card">
        <div className="rx-card-title"><h3>Methodology &amp; Disclaimer</h3></div>
        <p style={{ fontSize: 13, color: "#cbd5e1", lineHeight: 1.7 }}>{String(d["methodology"] || "Defensive OSINT using public sources only.")}</p>
        <p style={{ fontSize: 12, color: "var(--rx-muted)", lineHeight: 1.7 }}>{String(d["disclaimer"] || "")}</p>
      </div>
    </div>
  );
}

function SectionPreview({ value }: { value: unknown }) {
  const v = value as Record<string, unknown>;
  // Render smart previews for known shapes
  if (v && Array.isArray(v["findings"])) {
    const f = v["findings"] as Array<{ id: string; title: string; severity: string; category: string }>;
    return (
      <div className="rx-table-wrap">
        <table className="rx-table">
          <thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Category</th></tr></thead>
          <tbody>
            {f.slice(0, 40).map((x, i) => (
              <tr key={i}><td className="rx-mono">{x.id}</td><td>{x.title}</td><td><span className={`rx-sev rx-sev-${x.severity}`}>{x.severity}</span></td><td>{x.category}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  if (v && Array.isArray(v["subdomains"])) {
    const s = v["subdomains"] as string[];
    return <div className="rx-mono" style={{ fontSize: 12, lineHeight: 1.8 }}>{s.slice(0, 60).join(", ")}{s.length > 60 ? " (+" + (s.length - 60) + " more)" : ""}</div>;
  }
  if (v && Array.isArray(v["emails"])) {
    const e = v["emails"] as Array<{ email: string }>;
    return <div className="rx-mono" style={{ fontSize: 12, lineHeight: 1.8 }}>{e.slice(0, 60).map((x) => x.email).join(", ") || "(none)"}</div>;
  }
  return <div className="rx-code">{JSON.stringify(v, null, 2).slice(0, 8000)}</div>;
}
