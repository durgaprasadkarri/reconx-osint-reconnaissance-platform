"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, pushHistory, safeFilename } from "@/lib/client";

type AnyRec = Record<string, unknown>;

export default function IpPage() {
  const [target, setTarget] = useState("");
  const [data, setData] = useState<AnyRec | null>(null);
  const [rdap, setRdap] = useState<AnyRec | null>(null);
  const [loading, setLoading] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ ip intel ready — sources: ipwho.is / RDAP / DoH PTR", cls: "t-dim" }]);
  const abortRef = useRef<AbortController | null>(null);

  function push(t: string, c?: string) {
    setLines((p) => [...p.slice(-200), { text: t, cls: c }]);
  }

  function str(v: unknown): string {
    if (v === null || v === undefined) return "";
    return String(v);
  }

  async function run(kind: "analyze" | "rdap" | "reverse") {
    const t = target.trim();
    if (!t) {
      setErr("Enter an IPv4 or IPv6 address");
      return;
    }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(kind);
    setErr(null);
    push("$ ip-" + kind + " --target " + t, "t-green");
    try {
      const ep = kind === "analyze" ? "/api/ip/analyze" : kind === "rdap" ? "/api/ip/rdap" : "/api/ip/reverse";
      const r = await apiPost<AnyRec>(ep, { ip: t }, ctrl.signal);
      if (!r.ok || !r.data) {
        setErr(r.error || "Lookup failed");
        push("$ [!] " + (r.error || "lookup failed"), "t-red");
        return;
      }
      const d = r.data;
      if (kind === "rdap") {
        setRdap(d);
        push("$ [+] RDAP record retrieved", "t-blue");
      } else if (kind === "reverse") {
        const ptr = (d["ptr"] as string[]) || [];
        push("$ [+] PTR: " + (ptr.join(", ") || "(no PTR records)"), "t-blue");
        setData((prev) => ({ ...(prev || {}), ip: t, reverseDns: ptr, reverseSource: d["source"] }));
      } else {
        setData(d);
        push("$ [+] " + str(d["country"] || "?") + " / AS" + str(d["asn"] || "?") + " " + str(d["asnOrg"] || ""), "t-green");
        pushHistory({ id: String(Date.now()) + "-ip", target: t, scanType: "ip", label: "IP Intelligence", status: "completed", findings: 1, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: d });
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : "request failed";
      const name = e instanceof Error ? e.name : "";
      if (name === "AbortError") push("$ cancelled", "t-amber");
      else {
        setErr(msg);
        push("$ [!] " + msg, "t-red");
      }
    } finally {
      setLoading(null);
    }
  }

  const ptrList = ((data?.["reverseDns"] as string[]) || []).join(", ");
  const statusList = ((rdap?.["status"] as string[]) || []).join(", ");
  const entities = (rdap?.["entities"] as Array<{ handle?: string; roles?: string[]; name?: string }>) || [];

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">IP Intelligence</h1>
          <p className="rx-page-sub">Geolocation, ASN and ISP, network registration (RDAP), and reverse DNS for any public IPv4 or IPv6 address.</p>
        </div>
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 260px" }} placeholder="8.8.8.8" value={target} onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") run("analyze"); }} />
          <button className="rx-btn rx-btn-primary" disabled={!!loading} onClick={() => run("analyze")}>
            {loading === "analyze" ? <span className="rx-spinner" /> : <i className="fa-solid fa-play" />} Analyze IP
          </button>
          <button className="rx-btn rx-btn-ghost" disabled={!!loading} onClick={() => run("rdap")}>
            {loading === "rdap" ? <span className="rx-spinner" /> : <i className="fa-solid fa-id-card" />} RDAP Lookup
          </button>
          <button className="rx-btn rx-btn-ghost" disabled={!!loading} onClick={() => run("reverse")}>
            {loading === "reverse" ? <span className="rx-spinner" /> : <i className="fa-solid fa-arrow-right-arrow-left" />} DNS Reverse Lookup
          </button>
        </div>
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data && !rdap} onClick={() => downloadJson(safeFilename(target || "ip", "ip-intel"), { intel: data, rdap })}>
            <i className="fa-solid fa-download" /> Export JSON
          </button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) downloadCsv(safeFilename(target || "ip", "ip-intel"), [{ ...data, reverseDns: ((data["reverseDns"] as string[]) || []).join("; ") }]); }}>
            <i className="fa-solid fa-file-csv" /> Export CSV
          </button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => { if (data) copyText(JSON.stringify(data, null, 2)); }}>
            <i className="fa-solid fa-copy" /> Copy
          </button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "60%" }} /></div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — ip intel" />
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>IP Overview</h3>
            {data ? <span className="rx-badge rx-badge-green">resolved</span> : <span className="rx-badge rx-badge-gray">idle</span>}
          </div>
          {!data ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Analyze an IP to populate geolocation, ASN, ISP, and reverse DNS.</div>
          ) : (
            <dl className="rx-kv">
              <dt>IP</dt><dd className="rx-mono">{str(data["ip"])}</dd>
              <dt>Country</dt><dd>{str(data["country"]) || "-"} {str(data["city"]) || ""} {str(data["region"]) || ""}</dd>
              <dt>ASN</dt><dd className="rx-mono">{data["asn"] ? "AS" + str(data["asn"]) + " " + str(data["asnOrg"]) : "-"}</dd>
              <dt>ISP / Org</dt><dd>{str(data["isp"] || data["org"]) || "-"}</dd>
              <dt>Timezone</dt><dd>{str(data["timezone"]) || "-"}</dd>
              <dt>Reverse DNS</dt><dd className="rx-mono">{ptrList || "(no PTR)"}</dd>
            </dl>
          )}
        </div>
      </div>

      {rdap ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title"><h3>RDAP Registration</h3><span className="rx-badge rx-badge-purple">registry data</span></div>
          <dl className="rx-kv">
            <dt>Handle</dt><dd className="rx-mono">{str(rdap["handle"]) || "-"}</dd>
            <dt>Name</dt><dd>{str(rdap["name"]) || "-"}</dd>
            <dt>Range</dt><dd className="rx-mono">{str(rdap["startAddress"]) || "?"} to {str(rdap["endAddress"]) || "?"}</dd>
            <dt>Country</dt><dd>{str(rdap["country"]) || "-"}</dd>
            <dt>Type</dt><dd>{str(rdap["type"]) || "-"}</dd>
            <dt>Status</dt><dd>{statusList || "-"}</dd>
          </dl>
          {entities.length > 0 ? (
            <div className="rx-table-wrap" style={{ marginTop: 12 }}>
              <table className="rx-table">
                <thead><tr><th>Entity</th><th>Roles</th><th>Name</th></tr></thead>
                <tbody>
                  {entities.map((e, i) => (
                    <tr key={i}><td className="rx-mono">{e.handle || "-"}</td><td>{(e.roles || []).join(", ")}</td><td>{e.name || "-"}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      ) : null}

      {data ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Raw Intelligence</h3>
            <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => copyText(JSON.stringify(data, null, 2))}>Copy</button>
          </div>
          <div className="rx-code">{JSON.stringify(data, null, 2).slice(0, 6000)}</div>
        </div>
      ) : null}
    </div>
  );
}
