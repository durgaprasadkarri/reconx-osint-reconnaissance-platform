"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename } from "@/lib/client";

interface EmailRow { email: string; domain: string; source: string; validFormat: boolean; mxFound: boolean | null; pageUrl: string }
interface SearchData { domain: string; emails: EmailRow[]; count: number; pagesFetched: string[]; pagesFailed: string[]; note: string }

export default function EmailPage() {
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<SearchData | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ email intel ready — public website pages only (no mailbox access)", cls: "t-dim" }]);
  const abortRef = useRef<AbortController | null>(null);

  const push = (t: string, c?: string) => setLines((p) => [...p.slice(-200), { text: t, cls: c }]);

  async function search() {
    const t = target.trim();
    if (!t) { setErr("Enter a domain"); return; }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErr(null);
    push(`$ email-harvest --domain ${t}`, "t-green");
    push("$ fetching public pages (/, /contact, /about)…", "t-blue");
    try {
      const r = await apiPost<SearchData>("/api/email/search", { target: t }, ctrl.signal);
      if (!r.ok) { setErr(r.error || "Search failed"); push(`$ [!] ${r.error}`, "t-red"); return; }
      setData(r.data!);
      push(`$ [+] ${r.data!.count} emails from ${r.data!.pagesFetched.length} public pages`, "t-green");
      r.data!.pagesFetched.forEach((p) => push(`    ✓ ${p}`, "t-dim"));
      if (r.data!.pagesFailed.length) push(`    ✗ ${r.data!.pagesFailed.length} page(s) unreachable`, "t-amber");
      pushHistory({ id: `${Date.now()}-email`, target: t, scanType: "email", label: "Email Intelligence", status: "completed", findings: r.data!.count, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data });
    } catch (e) {
      if ((e as Error).name === "AbortError") push("$ cancelled", "t-amber");
      else { setErr((e as Error).message); push(`$ [!] ${(e as Error).message}`, "t-red"); }
    } finally {
      setLoading(false);
    }
  }

  async function validateAll() {
    if (!data || data.emails.length === 0) { setErr("Search emails first"); return; }
    setLoading(true);
    push("$ validating formats + MX records…", "t-blue");
    try {
      const r = await apiPost<{ results: Array<{ email: string; validFormat: boolean; mxFound: boolean | null; issues: string[] }> }>("/api/email/validate", { emails: data.emails.map((e) => e.email) });
      if (!r.ok) { setErr(r.error || "Validation failed"); return; }
      const map = new Map(r.data!.results.map((x) => [x.email, x]));
      setData({ ...data, emails: data.emails.map((e) => { const v = map.get(e.email); return v ? { ...e, validFormat: v.validFormat, mxFound: v.mxFound } : e; }) });
      push(`$ [+] validation complete: ${r.data!.results.filter((x) => x.validFormat).length}/${r.data!.results.length} valid format`, "t-green");
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  const filtered = data ? (filter ? data.emails.filter((e) => `${e.email} ${e.domain}`.toLowerCase().includes(filter.toLowerCase())) : data.emails) : [];

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Email Intelligence</h1>
          <p className="rx-page-sub">Discovers publicly indexed email addresses from the target&apos;s own public website pages. Format + MX validation included. No password attacks, no mailbox access, no exploitation — ever.</p>
        </div>
      </div>
      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 260px" }} placeholder="example.com" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => e.key === "Enter" && search()} />
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={search}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-magnifying-glass" />} Search Public Emails</button>
          <button className="rx-btn rx-btn-green" disabled={loading || !data} onClick={validateAll}><i className="fa-solid fa-circle-check" /> Validate Email Format</button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadJson(safeFilename(data.domain, "emails"), data)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadCsv(safeFilename(data.domain, "emails"), filtered as unknown as Array<Record<string, unknown>>)}><i className="fa-solid fa-file-csv" /> Export CSV</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "60%" }} /></div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — email harvester" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Collection Summary</h3>{data ? <span className="rx-badge rx-badge-green">{data.count} emails</span> : <span className="rx-badge rx-badge-gray">idle</span>}</div>
          {!data ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Search a domain to harvest public emails.</div> : (
            <>
              <dl className="rx-kv">
                <dt>Domain</dt><dd className="rx-mono">{data.domain}</dd>
                <dt>Pages fetched</dt><dd>{data.pagesFetched.length}</dd>
                <dt>Valid format</dt><dd>{data.emails.filter((e) => e.validFormat).length} / {data.emails.length}</dd>
                <dt>MX confirmed</dt><dd>{data.emails.filter((e) => e.mxFound === true).length} domains</dd>
              </dl>
              <div className="rx-alert rx-alert-info" style={{ marginTop: 12, fontSize: 12 }}>{data.note}</div>
            </>
          )}
        </div>
      </div>

      {data ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Discovered Emails ({filtered.length})</h3>
            <input className="rx-input" style={{ maxWidth: 260 }} placeholder="Search emails…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          {filtered.length === 0 ? <div className="rx-alert rx-alert-info">No publicly visible emails found on the target&apos;s main pages. This is a factual observation — not an error.</div> : (
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Email</th><th>Domain</th><th>Source</th><th>Format</th><th>MX</th><th></th></tr></thead>
                <tbody>
                  {filtered.map((e) => (
                    <tr key={e.email}>
                      <td className="rx-mono">{e.email}</td>
                      <td className="rx-mono">{e.domain}</td>
                      <td style={{ color: "var(--rx-muted)", fontSize: 12 }}>{e.source}<br /><span className="rx-mono" style={{ fontSize: 11 }}>{e.pageUrl}</span></td>
                      <td>{e.validFormat ? <span className="rx-badge rx-badge-green">valid</span> : <span className="rx-badge rx-badge-red">invalid</span>}</td>
                      <td>{e.mxFound === true ? <span className="rx-badge rx-badge-green">MX ✓</span> : e.mxFound === false ? <span className="rx-badge rx-badge-amber">no MX</span> : <span className="rx-badge rx-badge-gray">unknown</span>}</td>
                      <td><button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => copyText(e.email)}>Copy</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
}
