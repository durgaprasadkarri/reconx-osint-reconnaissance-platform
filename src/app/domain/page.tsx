"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename, toCsv } from "@/lib/client";

interface DomainData {
  domain: string;
  registrar: string | null;
  creationDate: string | null;
  expirationDate: string | null;
  updatedDate: string | null;
  status: string[];
  nameservers: string[];
  dns: Record<string, string[]>;
  dnsSources: Record<string, string>;
  ips: string[];
  whoisSource: string | null;
  partialErrors: string[];
  scannedAt: string;
}

export default function DomainPage() {
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState<string | null>(null);
  const [data, setData] = useState<DomainData | null>(null);
  const [dnsOnly, setDnsOnly] = useState<unknown>(null);
  const [whoisOnly, setWhoisOnly] = useState<unknown>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ domain recon module ready", cls: "t-dim" }]);
  const [detail, setDetail] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const push = (text: string, cls?: string) => setLines((p) => [...p.slice(-200), { text, cls }]);

  async function run(kind: "full" | "dns" | "whois") {
    const t = target.trim();
    if (!t) {
      setErr("Enter a domain (e.g. example.com)");
      return;
    }
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(kind);
    setErr(null);
    push(`$ ${kind === "full" ? "domain-scan" : kind} --target ${t}`, "t-green");
    try {
      const endpoint = kind === "full" ? "/api/domain/lookup" : kind === "dns" ? "/api/domain/dns" : "/api/domain/whois";
      const r = await apiPost(endpoint, { target: t }, ctrl.signal);
      if (!r.ok) {
        setErr(r.error || "Lookup failed");
        push(`$ [!] ${r.error}`, "t-red");
        return;
      }
      if (kind === "full") {
        setData(r.data as DomainData);
        const d = r.data as DomainData;
        push(`$ [+] registrar: ${d.registrar ?? "withheld"} • NS: ${d.nameservers.length} • IPs: ${d.ips.length}`, "t-blue");
        if (d.partialErrors?.length) push(`$ [!] partial: ${d.partialErrors.join(" | ").slice(0, 250)}`, "t-amber");
        pushHistory({ id: `${Date.now()}-domain`, target: d.domain, scanType: "domain", label: "Domain Recon", status: "completed", findings: d.ips.length, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: d });
      } else if (kind === "dns") {
        setDnsOnly(r.data);
        push(`$ [+] DNS records retrieved`, "t-blue");
        pushHistory({ id: `${Date.now()}-dns`, target: t, scanType: "dns", label: "DNS Lookup", status: "completed", findings: 0, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data });
      } else {
        setWhoisOnly(r.data);
        push(`$ [+] RDAP record retrieved`, "t-blue");
        pushHistory({ id: `${Date.now()}-whois`, target: t, scanType: "whois", label: "WHOIS/RDAP", status: "completed", findings: 0, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data });
      }
    } catch (e) {
      if ((e as Error).name === "AbortError") push("$ scan cancelled", "t-amber");
      else {
        setErr((e as Error).message);
        push(`$ [!] ${(e as Error).message}`, "t-red");
      }
    } finally {
      setLoading(null);
    }
  }

  const dnsRows = data ? Object.entries(data.dns).flatMap(([type, vals]) => (vals.length ? vals.map((v) => ({ type, value: v })) : [{ type, value: "(no records)" }])) : [];
  const filtered = filter ? dnsRows.filter((r) => `${r.type} ${r.value}`.toLowerCase().includes(filter.toLowerCase())) : dnsRows;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Domain Reconnaissance</h1>
          <p className="rx-page-sub">Live DNS-over-HTTPS (Cloudflare + Google) and RDAP/WHOIS lookups. Registrar, dates, nameservers, DNS records, and IPs from real public sources.</p>
        </div>
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 260px" }} placeholder="example.com" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => e.key === "Enter" && run("full")} />
          <button className="rx-btn rx-btn-primary" disabled={!!loading} onClick={() => run("full")}>{loading === "full" ? <span className="rx-spinner" /> : <i className="fa-solid fa-play" />} Start Domain Scan</button>
          <button className="rx-btn rx-btn-ghost" disabled={!!loading} onClick={() => run("dns")}>{loading === "dns" ? <span className="rx-spinner" /> : <i className="fa-solid fa-server" />} DNS Lookup</button>
          <button className="rx-btn rx-btn-ghost" disabled={!!loading} onClick={() => run("whois")}>{loading === "whois" ? <span className="rx-spinner" /> : <i className="fa-solid fa-id-card" />} WHOIS/RDAP Lookup</button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data && !dnsOnly && !whoisOnly} onClick={() => downloadJson(safeFilename(target || "domain", "domain"), data ?? dnsOnly ?? whoisOnly)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadCsv(safeFilename(data.domain, "dns"), dnsRows)}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={async () => { if (data) { const ok = await copyText(JSON.stringify(data, null, 2)); setCopied(ok); setTimeout(() => setCopied(false), 1500); } }}><i className="fa-solid fa-copy" /> {copied ? "Copied!" : "Copy"}</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}><i className="fa-solid fa-triangle-exclamation" /> {err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "65%", animation: "rx-pulse 1s infinite" }} /></div><div style={{ fontSize: 12, color: "var(--rx-muted)", marginTop: 6 }}>Querying live sources…</div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — domain recon" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Domain Identity</h3>{data ? <span className="rx-badge rx-badge-green">● {data.ips.length} IPs</span> : <span className="rx-badge rx-badge-gray">no scan yet</span>}</div>
          {!data ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Run a domain scan to populate registrar, dates, status, and nameservers.</div> : (
            <dl className="rx-kv">
              <dt>Domain</dt><dd className="rx-mono">{data.domain}</dd>
              <dt>Registrar</dt><dd>{data.registrar ?? <span style={{ color: "var(--rx-muted)" }}>withheld / unavailable</span>}</dd>
              <dt>Registered</dt><dd>{data.creationDate ? new Date(data.creationDate).toLocaleString() : "—"}</dd>
              <dt>Expires</dt><dd>{data.expirationDate ? new Date(data.expirationDate).toLocaleString() : "—"}</dd>
              <dt>Updated</dt><dd>{data.updatedDate ? new Date(data.updatedDate).toLocaleString() : "—"}</dd>
              <dt>Status</dt><dd>{data.status.length ? data.status.map((s) => <span key={s} className="rx-badge rx-badge-purple" style={{ marginRight: 6, marginBottom: 4 }}>{s}</span>) : "—"}</dd>
              <dt>Nameservers</dt><dd className="rx-mono">{data.nameservers.join(", ") || "—"}</dd>
              <dt>IP addresses</dt><dd className="rx-mono">{data.ips.join(", ") || "—"}</dd>
            </dl>
          )}
        </div>
      </div>

      {data ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title">
            <h3>DNS Records <span style={{ color: "var(--rx-muted)", fontWeight: 400 }}>({filtered.length} shown)</span></h3>
            <input className="rx-input" style={{ maxWidth: 260 }} placeholder="Search records…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>Type</th><th>Value</th><th>Source</th><th></th></tr></thead>
              <tbody>
                {filtered.slice(0, 200).map((r, i) => (
                  <tr key={i}>
                    <td><span className="rx-badge rx-badge-blue">{r.type}</span></td>
                    <td className="rx-mono">{r.value}</td>
                    <td style={{ color: "var(--rx-muted)" }}>{data.dnsSources[r.type] ?? "—"}</td>
                    <td><button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => setDetail(JSON.stringify(r, null, 2))}>View Details</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {detail ? <div style={{ marginTop: 12 }}><div className="rx-code">{detail}</div><button className="rx-btn rx-btn-ghost" style={{ marginTop: 8 }} onClick={() => setDetail(null)}>Close</button></div> : null}
        </div>
      ) : null}

      {dnsOnly || whoisOnly ? (
        <div className="rx-card">
          <div className="rx-card-title"><h3>Standalone Lookup Output</h3></div>
          <div className="rx-code">{JSON.stringify(dnsOnly ?? whoisOnly, null, 2).slice(0, 8000)}</div>
          <div className="rx-btn-row" style={{ marginTop: 10 }}>
            <button className="rx-btn rx-btn-ghost" onClick={() => downloadJson(safeFilename(target || "lookup", "lookup"), dnsOnly ?? whoisOnly)}><i className="fa-solid fa-download" /> Export JSON</button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function csvPreview(rows: Array<Record<string, unknown>>): string {
  return toCsv(rows).slice(0, 200);
}
