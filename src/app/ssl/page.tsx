"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename } from "@/lib/client";

type SslData = {
  host: string; port: number; protocol: string | null; cipher: string | null;
  authorized: boolean; authorizationError: string | null;
  cert: { subjectCN: string | null; issuerCN: string | null; issuerO: string | null; validFrom: string | null; validTo: string | null; daysUntilExpiry: number | null; serialNumber: string | null; fingerprint256: string | null; san: string[] } | null;
  chainLength: number; status: string; warnings: string[]; checkedAt: string;
};

export default function SslPage() {
  const [target, setTarget] = useState("");
  const [port, setPort] = useState("443");
  const [data, setData] = useState<SslData | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ ssl analyzer ready — direct TLS handshake inspection", cls: "t-dim" }]);
  const abortRef = useRef<AbortController | null>(null);
  function push(t: string, c?: string) { setLines((p) => [...p.slice(-200), { text: t, cls: c }]); }

  async function analyze() {
    const t = target.trim();
    if (!t) { setErr("Enter a hostname"); return; }
    const p = parseInt(port, 10) || 443;
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErr(null); setShowRaw(false);
    push("$ tls-inspect --host " + t + " --port " + p, "t-green");
    try {
      const r = await apiPost<SslData>("/api/ssl/analyze", { target: t, port: p }, ctrl.signal);
      if (!r.ok || !r.data) {
        const msg = r.error || "TLS analysis failed";
        setErr(msg);
        push("$ [!] " + msg, "t-red");
        if (r.data) {
          setData(r.data);
          push("$ partial TLS data captured despite error", "t-amber");
        }
        return;
      }
      setData(r.data);
      push("$ [+] protocol=" + (r.data.protocol || "?") + " cipher=" + (r.data.cipher || "?"), "t-blue");
      push("$ [+] CN=" + (r.data.cert?.subjectCN || "?") + " issuer=" + (r.data.cert?.issuerCN || "?"), "t-blue");
      if (r.data.warnings.length) r.data.warnings.forEach((w) => push("$ [!] " + w, "t-amber"));
      else push("$ [+] certificate valid, chain trusted", "t-green");
      pushHistory({ id: String(Date.now()) + "-ssl", target: t + ":" + p, scanType: "ssl", label: "SSL/TLS Analysis", status: "completed", findings: r.data.warnings.length, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "failed";
      if (msg.includes("abort") || (e instanceof Error && e.name === "AbortError")) push("$ cancelled", "t-amber");
      else { setErr(msg); push("$ [!] " + msg, "t-red"); }
    } finally {
      setLoading(false);
    }
  }

  function statusBadge(s: string) {
    if (s === "valid") return <span className="rx-badge rx-badge-green">valid</span>;
    if (s === "expired") return <span className="rx-badge rx-badge-red">expired</span>;
    if (s === "expiring_soon") return <span className="rx-badge rx-badge-amber">expiring soon</span>;
    if (s === "untrusted") return <span className="rx-badge rx-badge-amber">untrusted</span>;
    return <span className="rx-badge rx-badge-red">{s}</span>;
  }

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">SSL / TLS Analyzer</h1>
          <p className="rx-page-sub">Performs a live TLS handshake to inspect the presented certificate: issuer, subject, validity, protocol, cipher, chain trust, and expiry warnings.</p>
        </div>
      </div>
      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 240px" }} placeholder="example.com" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") analyze(); }} />
          <input className="rx-input" style={{ maxWidth: 120 }} placeholder="443" value={port} onChange={(e) => setPort(e.target.value)} />
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={analyze}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-lock" />} Analyze SSL</button>
          <button className="rx-btn rx-btn-ghost" disabled={loading} onClick={analyze}><i className="fa-solid fa-certificate" /> Check Certificate</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => setShowRaw((v) => !v)}><i className="fa-solid fa-eye" /> {showRaw ? "Hide Details" : "View Details"}</button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadJson(safeFilename(data.host, "ssl"), data); }}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadCsv(safeFilename(data.host, "ssl"), [{ host: data.host, port: data.port, status: data.status, protocol: data.protocol, cipher: data.cipher, subjectCN: data.cert?.subjectCN, issuer: data.cert?.issuerCN, validFrom: data.cert?.validFrom, validTo: data.cert?.validTo, daysUntilExpiry: data.cert?.daysUntilExpiry, trusted: data.authorized, san: (data.cert?.san || []).join("; "), warnings: data.warnings.join("; ") }]); }}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) copyText(JSON.stringify(data, null, 2)); }}><i className="fa-solid fa-copy" /> Copy</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "60%" }} /></div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — tls inspector" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Certificate</h3>{data ? statusBadge(data.status) : <span className="rx-badge rx-badge-gray">idle</span>}</div>
          {!data ? <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Analyze a host to inspect its live certificate.</div> : (
            <dl className="rx-kv">
              <dt>Subject CN</dt><dd className="rx-mono">{data.cert?.subjectCN || "-"}</dd>
              <dt>Issuer</dt><dd>{data.cert?.issuerCN || "-"} {data.cert?.issuerO ? "(" + data.cert.issuerO + ")" : ""}</dd>
              <dt>Valid from</dt><dd>{data.cert?.validFrom ? new Date(data.cert.validFrom).toLocaleString() : "-"}</dd>
              <dt>Valid until</dt><dd>{data.cert?.validTo ? new Date(data.cert.validTo).toLocaleString() : "-"} {data.cert?.daysUntilExpiry !== null && data.cert?.daysUntilExpiry !== undefined ? "(" + data.cert.daysUntilExpiry + " days)" : ""}</dd>
              <dt>Protocol</dt><dd className="rx-mono">{data.protocol || "-"}</dd>
              <dt>Cipher</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{data.cipher || "-"}</dd>
              <dt>Chain</dt><dd>{data.chainLength} cert(s) • {data.authorized ? "trusted" : "NOT trusted"}{data.authorizationError ? " — " + data.authorizationError : ""}</dd>
              <dt>SANs</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{(data.cert?.san || []).slice(0, 12).join(", ") || "-"}{(data.cert?.san || []).length > 12 ? " (+" + ((data.cert?.san || []).length - 12) + " more)" : ""}</dd>
            </dl>
          )}
        </div>
      </div>

      {data && data.warnings.length > 0 ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title"><h3>Warnings</h3></div>
          {data.warnings.map((w, i) => <div key={i} className="rx-alert rx-alert-warn" style={{ marginBottom: 8 }}><i className="fa-solid fa-triangle-exclamation" /> {w}</div>)}
        </div>
      ) : null}

      {data && showRaw ? (
        <div className="rx-card">
          <div className="rx-card-title"><h3>Full Details</h3></div>
          <div className="rx-code">{JSON.stringify(data, null, 2)}</div>
        </div>
      ) : null}
    </div>
  );
}
