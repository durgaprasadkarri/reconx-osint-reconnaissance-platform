"use client";

import { useEffect, useMemo, useState } from "react";
import { apiGet, apiPost, copyText, downloadJson } from "@/lib/client";

interface ScanOption { id: number; target: string; scanType: string; username?: string; status: string; createdAt: string }

type DiffList = { added: string[]; removed: string[]; unchanged: number };

interface CompareData {
  a: { id: number | null; target: string; scanType: string; username: string; createdAt: string };
  b: { id: number | null; target: string; scanType: string; username: string; createdAt: string };
  subdomains: DiffList;
  ips: DiffList;
  emails: DiffList;
  technologies: DiffList;
  openPorts: DiffList;
  missingHeadersBefore: string[];
  missingHeadersAfter: string[];
  missingHeadersFixed: string[];
  missingHeadersNew: string[];
  changedDns: Array<{ type: string; before: string; after: string }>;
  changedHeaders: Array<{ header: string; before: string; after: string }>;
  findingsAdded: Array<{ title: string; severity: string }>;
  findingsResolved: Array<{ title: string; severity: string }>;
  cert: { subjectChanged: boolean; issuerChanged: boolean; expiryBefore: string | null; expiryAfter: string | null; daysDelta: number | null };
  totals: Record<string, [number, number]>;
  changeCount: number;
  comparedAt: string;
}

export default function ComparePage() {
  const [scans, setScans] = useState<ScanOption[]>([]);
  const [aId, setAId] = useState<string>("");
  const [bId, setBId] = useState<string>("");
  const [data, setData] = useState<CompareData | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    apiGet<ScanOption[]>("/api/scans?limit=60").then((r) => {
      if (r.ok && r.data) setScans(r.data);
      else setErr(r.error || "Failed to load scans");
    });
  }, []);

  const grouped = useMemo(() => {
    const m = new Map<string, ScanOption[]>();
    for (const s of scans) {
      const arr = m.get(s.target) ?? [];
      arr.push(s);
      m.set(s.target, arr);
    }
    return [...m.entries()].filter(([, arr]) => arr.length > 0);
  }, [scans]);

  async function compare() {
    const a = parseInt(aId, 10);
    const b = parseInt(bId, 10);
    if (!Number.isInteger(a) || !Number.isInteger(b)) { setErr("Select two scans to compare"); return; }
    if (a === b) { setErr("Pick two different scans"); return; }
    setLoading(true); setErr(null); setData(null);
    const r = await apiPost<CompareData>("/api/compare", { aId: a, bId: b });
    setLoading(false);
    if (!r.ok || !r.data) { setErr(r.error || "Compare failed"); return; }
    setData(r.data);
  }

  function DiffRow({ label, d }: { label: string; d: DiffList }) {
    const changed = d.added.length + d.removed.length;
    return (
      <tr>
        <td><strong>{label}</strong></td>
        <td>{changed === 0 ? <span className="rx-badge rx-badge-gray">no change</span> : <span className={`rx-badge ${d.added.length ? "rx-badge-amber" : "rx-badge-blue"}`}>{changed} change(s)</span>}</td>
        <td style={{ fontSize: 12, color: "#6ee7b7" }}>{d.added.length ? "+ " + d.added.slice(0, 6).join(", ") + (d.added.length > 6 ? " (+" + (d.added.length - 6) + ")" : "") : "—"}</td>
        <td style={{ fontSize: 12, color: "#fda4af" }}>{d.removed.length ? "− " + d.removed.slice(0, 6).join(", ") + (d.removed.length > 6 ? " (+" + (d.removed.length - 6) + ")" : "") : "—"}</td>
        <td style={{ color: "var(--rx-muted)" }}>{d.unchanged}</td>
      </tr>
    );
  }

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Scan Comparison</h1>
          <p className="rx-page-sub">Diff any two stored scans to see what changed over time: new or vanished subdomains, IP churn, DNS record edits, header changes, certificate rotation, and findings that appeared or were resolved.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={compare}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-code-compare" />} Compare</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadJson("reconx-compare", data)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && copyText(JSON.stringify(data, null, 2))}><i className="fa-solid fa-copy" /> Copy</button>
          <button className="rx-btn rx-btn-purple" disabled={!data} onClick={() => window.print()}><i className="fa-solid fa-print" /> Print</button>
        </div>
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(240px,1fr))", gap: 12 }}>
          <div>
            <label style={{ fontSize: 12, color: "var(--rx-muted)", fontWeight: 700, display: "block", marginBottom: 6 }}>BASELINE (before)</label>
            <select className="rx-select" value={aId} onChange={(e) => setAId(e.target.value)}>
              <option value="">Select scan…</option>
              {grouped.map(([target, arr]) => (
                <optgroup key={target} label={target}>
                  {arr.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.scanType} — {new Date(s.createdAt).toLocaleString()}</option>)}
                </optgroup>
              ))}
            </select>
          </div>
          <div>
            <label style={{ fontSize: 12, color: "var(--rx-muted)", fontWeight: 700, display: "block", marginBottom: 6 }}>CURRENT (after)</label>
            <select className="rx-select" value={bId} onChange={(e) => setBId(e.target.value)}>
              <option value="">Select scan…</option>
              {grouped.map(([target, arr]) => (
                <optgroup key={target} label={target}>
                  {arr.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.scanType} — {new Date(s.createdAt).toLocaleString()}</option>)}
                </optgroup>
              ))}
            </select>
          </div>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {scans.length === 0 && !loading ? <div className="rx-alert rx-alert-info" style={{ marginTop: 12 }}>No stored scans yet. Run scans in any module first — they are recorded automatically and become comparable here.</div> : null}
      </div>

      {data ? (
        <>
          <div className="rx-card" style={{ marginBottom: 16 }}>
            <div className="rx-card-title">
              <h3>{data.a.target} → {data.b.target}</h3>
              <span className={`rx-badge ${data.changeCount === 0 ? "rx-badge-green" : data.changeCount > 10 ? "rx-badge-amber" : "rx-badge-blue"}`}>{data.changeCount} total change(s)</span>
            </div>
            <dl className="rx-kv">
              <dt>Baseline</dt><dd>#{data.a.id ?? "-"} {data.a.scanType} by {data.a.username} — {data.a.createdAt !== "-" ? new Date(data.a.createdAt).toLocaleString() : "-"}</dd>
              <dt>Current</dt><dd>#{data.b.id ?? "-"} {data.b.scanType} by {data.b.username} — {data.b.createdAt !== "-" ? new Date(data.b.createdAt).toLocaleString() : "-"}</dd>
            </dl>
            <div className="rx-table-wrap" style={{ marginTop: 12 }}>
              <table className="rx-table">
                <thead><tr><th>Metric</th><th>Before</th><th>After</th><th>Delta</th></tr></thead>
                <tbody>
                  {Object.entries(data.totals).map(([k, v]) => (
                    <tr key={k}>
                      <td><strong>{k}</strong></td>
                      <td>{v[0]}</td>
                      <td>{v[1]}</td>
                      <td>{v[1] - v[0] === 0 ? <span className="rx-badge rx-badge-gray">0</span> : <span className={`rx-badge ${v[1] > v[0] ? "rx-badge-amber" : "rx-badge-green"}`}>{v[1] > v[0] ? "+" : ""}{v[1] - v[0]}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rx-card" style={{ marginBottom: 16 }}>
            <div className="rx-card-title"><h3>Asset Changes</h3></div>
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Asset</th><th>Change</th><th>Added</th><th>Removed</th><th>Unchanged</th></tr></thead>
                <tbody>
                  <DiffRow label="Subdomains" d={data.subdomains} />
                  <DiffRow label="IP addresses" d={data.ips} />
                  <DiffRow label="Emails" d={data.emails} />
                  <DiffRow label="Technologies" d={data.technologies} />
                  <DiffRow label="Open ports" d={data.openPorts} />
                </tbody>
              </table>
            </div>
          </div>

          {data.changedDns.length > 0 ? (
            <div className="rx-card" style={{ marginBottom: 16 }}>
              <div className="rx-card-title"><h3>DNS Record Changes ({data.changedDns.length})</h3></div>
              <div className="rx-table-wrap">
                <table className="rx-table">
                  <thead><tr><th>Type</th><th>Before</th><th>After</th></tr></thead>
                  <tbody>
                    {data.changedDns.map((c) => (
                      <tr key={c.type}><td><span className="rx-badge rx-badge-blue">{c.type}</span></td><td className="rx-mono" style={{ fontSize: 12, color: "#fda4af" }}>{c.before || "(none)"}</td><td className="rx-mono" style={{ fontSize: 12, color: "#6ee7b7" }}>{c.after || "(none)"}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}

          {data.changedHeaders.length > 0 ? (
            <div className="rx-card" style={{ marginBottom: 16 }}>
              <div className="rx-card-title"><h3>HTTP Header Changes ({data.changedHeaders.length})</h3></div>
              <div className="rx-table-wrap">
                <table className="rx-table">
                  <thead><tr><th>Header</th><th>Before</th><th>After</th></tr></thead>
                  <tbody>
                    {data.changedHeaders.map((c) => (
                      <tr key={c.header}><td className="rx-mono">{c.header}</td><td className="rx-mono" style={{ fontSize: 11 }}>{c.before || "(absent)"}</td><td className="rx-mono" style={{ fontSize: 11 }}>{c.after || "(absent)"}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}

          <div className="rx-two-col" style={{ marginBottom: 16 }}>
            <div className="rx-card">
              <div className="rx-card-title"><h3>Security Headers</h3></div>
              {data.missingHeadersFixed.length === 0 && data.missingHeadersNew.length === 0 ? (
                <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Same set of missing headers in both scans ({data.missingHeadersAfter.length || 0} still missing).</div>
              ) : null}
              {data.missingHeadersFixed.length ? <div className="rx-alert rx-alert-ok" style={{ marginBottom: 8 }}>Fixed: {data.missingHeadersFixed.join(", ")}</div> : null}
              {data.missingHeadersNew.length ? <div className="rx-alert rx-alert-error" style={{ marginBottom: 8 }}>Newly missing: {data.missingHeadersNew.join(", ")}</div> : null}
            </div>
            <div className="rx-card">
              <div className="rx-card-title"><h3>Certificate</h3></div>
              <dl className="rx-kv">
                <dt>Rotated</dt><dd>{data.cert.subjectChanged || data.cert.issuerChanged ? <span className="rx-badge rx-badge-amber">yes</span> : <span className="rx-badge rx-badge-gray">no</span>}</dd>
                <dt>Expiry before</dt><dd>{data.cert.expiryBefore ? new Date(data.cert.expiryBefore).toLocaleDateString() : "—"}</dd>
                <dt>Expiry after</dt><dd>{data.cert.expiryAfter ? new Date(data.cert.expiryAfter).toLocaleDateString() : "—"}</dd>
                <dt>Days delta</dt><dd>{data.cert.daysDelta !== null ? (data.cert.daysDelta > 0 ? "+" : "") + data.cert.daysDelta + " days" : "—"}</dd>
              </dl>
            </div>
          </div>

          {data.findingsAdded.length > 0 || data.findingsResolved.length > 0 ? (
            <div className="rx-card">
              <div className="rx-card-title"><h3>Finding Movement</h3></div>
              {data.findingsAdded.length ? (
                <div style={{ marginBottom: 10 }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: "#fda4af", marginBottom: 6 }}>NEW FINDINGS ({data.findingsAdded.length})</div>
                  {data.findingsAdded.map((f, i) => <div key={i} style={{ fontSize: 13, marginBottom: 4 }}><span className={`rx-sev rx-sev-${f.severity}`}>{f.severity}</span> — {f.title}</div>)}
                </div>
              ) : null}
              {data.findingsResolved.length ? (
                <div>
                  <div style={{ fontSize: 12, fontWeight: 700, color: "#6ee7b7", marginBottom: 6 }}>RESOLVED ({data.findingsResolved.length})</div>
                  {data.findingsResolved.map((f, i) => <div key={i} style={{ fontSize: 13, marginBottom: 4 }}><span className={`rx-sev rx-sev-${f.severity}`}>{f.severity}</span> — {f.title}</div>)}
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
}
