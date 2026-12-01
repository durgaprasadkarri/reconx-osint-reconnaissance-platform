"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename } from "@/lib/client";

type TechData = {
  target: string; finalUrl: string; redirectChain: string[]; httpsAvailable: boolean; httpStatus: number;
  headers: Record<string, string>; server: string | null; poweredBy: string | null;
  frameworkIndicators: string[]; cmsIndicators: string[]; jsLibraries: string[];
  securityHeaders: Array<{ header: string; present: boolean; value: string | null; recommendation: string }>;
  cookies: string[]; title: string | null; generator: string | null; checkedAt: string;
};

export default function TechPage() {
  const [target, setTarget] = useState("");
  const [data, setData] = useState<TechData | null>(null);
  const [loading, setLoading] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ tech profiler ready — passive HTTP response analysis", cls: "t-dim" }]);
  const abortRef = useRef<AbortController | null>(null);
  function push(t: string, c?: string) { setLines((p) => [...p.slice(-200), { text: t, cls: c }]); }

  async function run(kind: "detect" | "headers") {
    const t = target.trim();
    if (!t) { setErr("Enter a domain or URL"); return; }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(kind); setErr(null);
    push("$ tech-" + kind + " --target " + t, "t-green");
    try {
      const ep = kind === "detect" ? "/api/tech/detect" : "/api/tech/headers";
      const r = await apiPost<TechData>(ep, { target: t }, ctrl.signal);
      if (!r.ok || !r.data) { setErr(r.error || "Detection failed"); push("$ [!] " + (r.error || "failed"), "t-red"); return; }
      setData((prev) => ({ ...(r.data as TechData), frameworkIndicators: (r.data as TechData).frameworkIndicators || prev?.frameworkIndicators || [], cmsIndicators: (r.data as TechData).cmsIndicators || prev?.cmsIndicators || [], jsLibraries: (r.data as TechData).jsLibraries || prev?.jsLibraries || [] }));
      const d = r.data;
      push("$ [+] " + d.httpStatus + " " + d.finalUrl + " • https=" + (d.httpsAvailable ? "yes" : "NO"), d.httpsAvailable ? "t-green" : "t-red");
      if (d.server) push("$ server: " + d.server, "t-blue");
      if (d.securityHeaders) {
        const missing = d.securityHeaders.filter((h) => !h.present).map((h) => h.header);
        if (missing.length) push("$ [!] missing headers: " + missing.join(", "), "t-amber");
        else push("$ [+] all checked security headers present", "t-green");
      }
      if (kind === "detect") pushHistory({ id: String(Date.now()) + "-tech", target: t, scanType: "tech", label: "Technology Detection", status: "completed", findings: d.securityHeaders?.filter((h) => !h.present).length || 0, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: d });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "failed";
      if (e instanceof Error && e.name === "AbortError") push("$ cancelled", "t-amber");
      else { setErr(msg); push("$ [!] " + msg, "t-red"); }
    } finally {
      setLoading(null);
    }
  }

  const headerEntries = data ? Object.entries(data.headers) : [];
  const filteredHeaders = filter ? headerEntries.filter(([k, v]) => (k + " " + v).toLowerCase().includes(filter.toLowerCase())) : headerEntries;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Technology Detection</h1>
          <p className="rx-page-sub">Passive analysis of public HTTP responses: web server, frameworks, CMS, JS libraries, security headers, cookies, and HTTPS availability.</p>
        </div>
      </div>
      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 260px" }} placeholder="example.com or https://example.com" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") run("detect"); }} />
          <button className="rx-btn rx-btn-primary" disabled={!!loading} onClick={() => run("detect")}>{loading === "detect" ? <span className="rx-spinner" /> : <i className="fa-solid fa-microchip" />} Detect Technologies</button>
          <button className="rx-btn rx-btn-ghost" disabled={!!loading} onClick={() => run("headers")}>{loading === "headers" ? <span className="rx-spinner" /> : <i className="fa-solid fa-list" />} Analyze HTTP Headers</button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadJson(safeFilename(data.target, "tech"), data); }}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadCsv(safeFilename(data.target, "headers"), data.securityHeaders.map((h) => ({ header: h.header, present: h.present, value: h.value, recommendation: h.recommendation }))); }}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) copyText(JSON.stringify(data, null, 2)); }}><i className="fa-solid fa-copy" /> Copy</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "60%" }} /></div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — tech profiler" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Stack Fingerprint</h3>{data ? <span className={`rx-badge ${data.httpsAvailable ? "rx-badge-green" : "rx-badge-red"}`}>{data.httpsAvailable ? "HTTPS ✓" : "NO HTTPS"}</span> : <span className="rx-badge rx-badge-gray">idle</span>}</div>
          {!data ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Detect technologies to fingerprint the stack.</div> : (
            <dl className="rx-kv">
              <dt>Final URL</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{data.finalUrl} ({data.httpStatus})</dd>
              <dt>Title</dt><dd>{data.title || "-"}</dd>
              <dt>Server</dt><dd className="rx-mono">{data.server || "-"}</dd>
              <dt>Powered-By</dt><dd className="rx-mono">{data.poweredBy || "-"}</dd>
              <dt>Generator</dt><dd>{data.generator || "-"}</dd>
              <dt>Frameworks</dt><dd>{data.frameworkIndicators.length ? data.frameworkIndicators.map((f) => <span key={f} className="rx-badge rx-badge-blue" style={{ marginRight: 6, marginBottom: 4 }}>{f}</span>) : <span style={{ color: "var(--rx-muted)" }}>none detected</span>}</dd>
              <dt>CMS</dt><dd>{data.cmsIndicators.length ? data.cmsIndicators.map((f) => <span key={f} className="rx-badge rx-badge-purple" style={{ marginRight: 6, marginBottom: 4 }}>{f}</span>) : <span style={{ color: "var(--rx-muted)" }}>none detected</span>}</dd>
              <dt>Libraries</dt><dd>{data.jsLibraries.length ? data.jsLibraries.map((f) => <span key={f} className="rx-badge rx-badge-gray" style={{ marginRight: 6, marginBottom: 4 }}>{f}</span>) : <span style={{ color: "var(--rx-muted)" }}>none detected</span>}</dd>
            </dl>
          )}
        </div>
      </div>

      {data ? (
        <>
          <div className="rx-card" style={{ marginBottom: 16 }}>
            <div className="rx-card-title"><h3>Security Headers</h3><span className="rx-badge rx-badge-amber">{data.securityHeaders.filter((h) => !h.present).length} missing</span></div>
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Header</th><th>Status</th><th>Value</th><th>Guidance</th></tr></thead>
                <tbody>
                  {data.securityHeaders.map((h) => (
                    <tr key={h.header}>
                      <td className="rx-mono">{h.header}</td>
                      <td>{h.present ? <span className="rx-badge rx-badge-green">present</span> : <span className="rx-badge rx-badge-red">missing</span>}</td>
                      <td className="rx-mono" style={{ fontSize: 11, maxWidth: 300 }}>{h.value || "-"}</td>
                      <td style={{ color: "var(--rx-muted)", fontSize: 12 }}>{h.recommendation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          <div className="rx-card">
            <div className="rx-card-title">
              <h3>All Response Headers ({filteredHeaders.length})</h3>
              <input className="rx-input" style={{ maxWidth: 240 }} placeholder="Filter headers…" value={filter} onChange={(e) => setFilter(e.target.value)} />
            </div>
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Name</th><th>Value</th></tr></thead>
                <tbody>
                  {filteredHeaders.map(([k, v]) => (
                    <tr key={k}><td className="rx-mono">{k}</td><td className="rx-mono" style={{ fontSize: 12 }}>{v.slice(0, 400)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
}
