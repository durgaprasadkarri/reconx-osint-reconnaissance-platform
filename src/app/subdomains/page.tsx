"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename } from "@/lib/client";

interface CtData { domain: string; subdomains: string[]; count: number; issuers: string[]; source: string; queriedAt: string }
interface VerifyRow { subdomain: string; ips: string[]; status: string; error?: string }

export default function SubdomainsPage() {
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [data, setData] = useState<CtData | null>(null);
  const [verified, setVerified] = useState<VerifyRow[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ subdomain module ready — source: crt.sh (Certificate Transparency)", cls: "t-dim" }]);
  const [progress, setProgress] = useState(0);
  const abortRef = useRef<AbortController | null>(null);

  const push = (t: string, c?: string) => setLines((p) => [...p.slice(-250), { text: t, cls: c }]);

  async function discover() {
    const t = target.trim();
    if (!t) { setErr("Enter a domain"); return; }
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErr(null); setVerified(null); setProgress(20);
    push(`$ ct-discover --domain ${t}`, "t-green");
    push("$ querying https://crt.sh (public CT logs)…", "t-blue");
    try {
      const r = await apiPost<CtData>("/api/subdomains/discover", { target: t }, ctrl.signal);
      setProgress(90);
      if (!r.ok) { setErr(r.error || "Discovery failed"); push(`$ [!] ${r.error}`, "t-red"); return; }
      setData(r.data!);
      setProgress(100);
      push(`$ [+] ${r.data!.count} unique subdomains from CT logs`, "t-green");
      push(`$ issuers: ${(r.data!.issuers.slice(0, 4).join(", ") || "n/a")}`, "t-purple");
      pushHistory({ id: `${Date.now()}-subs`, target: t, scanType: "subdomains", label: "Subdomain Discovery", status: "completed", findings: r.data!.count, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data });
    } catch (e) {
      if ((e as Error).name === "AbortError") push("$ cancelled", "t-amber");
      else { setErr((e as Error).message); push(`$ [!] ${(e as Error).message}`, "t-red"); }
    } finally {
      setLoading(false);
      setTimeout(() => setProgress(0), 1200);
    }
  }

  async function verify() {
    if (!data || data.subdomains.length === 0) { setErr("Discover subdomains first"); return; }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setVerifying(true); setErr(null);
    push(`$ dns-verify --count ${Math.min(data.subdomains.length, 200)} (DoH A+AAAA)…`, "t-green");
    try {
      const r = await apiPost<{ results: VerifyRow[]; resolved: number; total: number }>("/api/subdomains/verify", { subdomains: data.subdomains.slice(0, 200) }, ctrl.signal);
      if (!r.ok) { setErr(r.error || "Verify failed"); push(`$ [!] ${r.error}`, "t-red"); return; }
      setVerified(r.data!.results);
      push(`$ [+] ${r.data!.resolved}/${r.data!.total} resolve to live DNS`, "t-green");
    } catch (e) {
      if ((e as Error).name === "AbortError") push("$ verify cancelled", "t-amber");
      else { setErr((e as Error).message); push(`$ [!] ${(e as Error).message}`, "t-red"); }
    } finally {
      setVerifying(false);
    }
  }

  const list = verified
    ? verified.map((v) => ({ subdomain: v.subdomain, ips: v.ips.join(", ") || "—", status: v.status }))
    : (data?.subdomains ?? []).map((s) => ({ subdomain: s, ips: "—", status: "unverified" }));
  const filtered = filter ? list.filter((r) => r.subdomain.toLowerCase().includes(filter.toLowerCase())) : list;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Subdomain Discovery</h1>
          <p className="rx-page-sub">Enumerates subdomains from public Certificate Transparency logs (crt.sh) — no brute-forcing. Optional DNS verification resolves each name via DoH.</p>
        </div>
      </div>
      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 260px" }} placeholder="example.com" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => e.key === "Enter" && discover()} />
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={discover}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-magnifying-glass" />} Discover Subdomains</button>
          <button className="rx-btn rx-btn-green" disabled={!data || verifying} onClick={verify}>{verifying ? <span className="rx-spinner" /> : <i className="fa-solid fa-circle-check" />} Verify DNS</button>
          {loading || verifying ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadJson(safeFilename(data.domain, "subdomains"), data)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadCsv(safeFilename(data.domain, "subdomains"), filtered)}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && copyText(data.subdomains.join("\n"))}><i className="fa-solid fa-copy" /> Copy List</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={discover}><i className="fa-solid fa-rotate-right" /> Refresh</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {progress > 0 ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: `${progress}%` }} /></div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — ct harvester" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Discovery Summary</h3>{data ? <span className="rx-badge rx-badge-green">{data.count} found</span> : <span className="rx-badge rx-badge-gray">idle</span>}</div>
          {!data ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Run discovery to query live CT logs.</div> : (
            <dl className="rx-kv">
              <dt>Domain</dt><dd className="rx-mono">{data.domain}</dd>
              <dt>Total</dt><dd><strong>{data.count}</strong> unique subdomains</dd>
              <dt>Verified</dt><dd>{verified ? `${verified.filter((v) => v.status === "resolves").length} resolve / ${verified.length} checked` : "not yet verified"}</dd>
              <dt>Issuers seen</dt><dd>{data.issuers.join(", ") || "—"}</dd>
              <dt>Source</dt><dd className="rx-mono" style={{ fontSize: 11 }}>crt.sh CT API</dd>
            </dl>
          )}
        </div>
      </div>

      {data ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Results ({filtered.length}{verified ? ` • ${verified.filter((v) => v.status === "resolves").length} live` : ""})</h3>
            <input className="rx-input" style={{ maxWidth: 260 }} placeholder="Search subdomains…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          <div className="rx-table-wrap" style={{ maxHeight: 480, overflowY: "auto" }}>
            <table className="rx-table">
              <thead><tr><th>Subdomain</th><th>Resolved IPs</th><th>DNS Status</th><th></th></tr></thead>
              <tbody>
                {filtered.slice(0, 500).map((r) => (
                  <tr key={r.subdomain}>
                    <td className="rx-mono">{r.subdomain}</td>
                    <td className="rx-mono" style={{ fontSize: 12 }}>{r.ips}</td>
                    <td>{r.status === "resolves" ? <span className="rx-badge rx-badge-green">resolves</span> : r.status === "no_records" ? <span className="rx-badge rx-badge-gray">no records</span> : r.status === "error" ? <span className="rx-badge rx-badge-red">error</span> : <span className="rx-badge rx-badge-blue">unverified</span>}</td>
                    <td><button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => copyText(r.subdomain)}>Copy</button></td>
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
