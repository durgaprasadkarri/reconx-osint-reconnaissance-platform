"use client";

import { useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiPost, copyText, downloadCsv, downloadJson, getUsername, pushHistory, safeFilename } from "@/lib/client";

interface Analysis {
  input: string;
  parseable: boolean;
  valid: boolean;
  possible: boolean;
  possibleReason: string;
  numberType: string;
  e164: string | null;
  international: string | null;
  national: string | null;
  rfc3966: string | null;
  countryCode: number | null;
  countryIso: string | null;
  countryName: string | null;
  nationalNumber: string | null;
  nationalDestinationCodeLength: number;
  extension: string | null;
  isNanpa: boolean;
  geocoding: string | null;
  carrierHint: string | null;
  timezones: string[];
  localTime: string | null;
  exampleNumber: string | null;
  outOfCountryFormat: string | null;
  error: string | null;
  note: string;
}

interface Discovered {
  e164: string | null;
  raw: string;
  valid: boolean;
  numberType: string;
  countryIso: string | null;
  countryName: string | null;
  geocoding: string | null;
  carrierHint: string | null;
  pageUrl: string;
  context: string;
}

interface Discovery {
  domain: string;
  phones: Discovered[];
  count: number;
  pagesFetched: string[];
  pagesFailed: string[];
  countryHint: string | null;
  countryHintSource: string | null;
}

interface ValidationRow { input: string; valid: boolean; possible: boolean; e164: string | null; countryIso: string | null; numberType: string; issue: string | null }

const REGIONS = ["", "US", "GB", "DE", "FR", "IN", "AU", "CA", "NL", "SG", "JP", "BR", "AE", "ZA", "SE", "CH", "IT", "ES"];

export default function PhonePage() {
  const [phone, setPhone] = useState("");
  const [domain, setDomain] = useState("");
  const [region, setRegion] = useState("");
  const [bulk, setBulk] = useState("");
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [discovery, setDiscovery] = useState<Discovery | null>(null);
  const [validation, setValidation] = useState<ValidationRow[] | null>(null);
  const [loading, setLoading] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [detail, setDetail] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [lines, setLines] = useState<TermLine[]>([
    { text: "$ phone intel ready — offline ITU metadata (no subscriber lookups)", cls: "t-dim" },
  ]);
  const abortRef = useRef<AbortController | null>(null);

  function push(t: string, c?: string) {
    setLines((p) => [...p.slice(-250), { text: t, cls: c }]);
  }

  async function analyze() {
    const t = phone.trim();
    if (!t) { setErr("Enter a phone number (international format works best, e.g. +44 20 7183 8750)"); return; }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading("analyze"); setErr(null); setDetail(null);
    push("$ phone-analyze --number " + t + (region ? " --region " + region : ""), "t-green");
    try {
      const r = await apiPost<Analysis>("/api/phone/analyze", { phone: t, region: region || undefined }, ctrl.signal);
      if (r.data) setAnalysis(r.data);
      if (!r.ok) {
        setErr(r.error || "Analysis failed");
        push("$ [!] " + (r.error || "failed"), "t-red");
        return;
      }
      const d = r.data!;
      push("$ [+] E.164: " + (d.e164 || "-") + " • " + (d.countryName || d.countryIso || "?") + " • " + d.numberType, "t-blue");
      push("$ [+] valid=" + d.valid + " possible=" + d.possible + " (" + d.possibleReason + ")", d.valid ? "t-green" : "t-amber");
      if (d.geocoding) push("$ [+] offline geocoding: " + d.geocoding, "t-purple");
      if (d.carrierHint) push("$ [+] numbering-range carrier hint: " + d.carrierHint + " (metadata only — not a live subscriber record)", "t-purple");
      if (d.timezones.length) push("$ [+] timezones: " + d.timezones.slice(0, 4).join(", ") + (d.localTime ? " • local time ≈ " + d.localTime : ""), "t-dim");
      if (!d.valid) push("$ [!] number parses but is not a valid allocated number — verify before use", "t-amber");
      pushHistory({ id: String(Date.now()) + "-phone", target: d.e164 || t, scanType: "phone", label: "Phone Number Analysis", status: "completed", findings: d.valid ? 0 : 1, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: d, username: getUsername() || "anonymous" });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "failed";
      if (e instanceof Error && e.name === "AbortError") push("$ cancelled", "t-amber");
      else { setErr(msg); push("$ [!] " + msg, "t-red"); }
    } finally {
      setLoading(null);
    }
  }

  async function discover() {
    const t = domain.trim();
    if (!t) { setErr("Enter a domain to search for publicly listed phone numbers"); return; }
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading("discover"); setErr(null);
    push("$ phone-discover --domain " + t, "t-green");
    push("$ fetching public pages (/, /contact, /about, /imprint)…", "t-blue");
    try {
      const r = await apiPost<Discovery>("/api/phone/discover", { target: t }, ctrl.signal);
      if (!r.ok || !r.data) { setErr(r.error || "Discovery failed"); push("$ [!] " + (r.error || "failed"), "t-red"); return; }
      setDiscovery(r.data);
      push("$ [+] " + r.data.count + " phone number(s) from " + r.data.pagesFetched.length + " public page(s)", "t-green");
      r.data.pagesFetched.forEach((p) => push("    scanned " + p, "t-dim"));
      if (r.data.pagesFailed.length) push("    " + r.data.pagesFailed.length + " page(s) unreachable", "t-amber");
      if (r.data.countryHint) push("$ region hint from hosting IP " + (r.data.countryHintSource || "") + " → " + r.data.countryHint, "t-purple");
      r.data.phones.slice(0, 10).forEach((p) => push("    " + (p.e164 || p.raw) + "  [" + p.numberType + (p.countryIso ? " / " + p.countryIso : "") + "]", "t-blue"));
      pushHistory({ id: String(Date.now()) + "-phonedisc", target: t, scanType: "phone-discover", label: "Phone Discovery", status: "completed", findings: r.data.count, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: r.data, username: getUsername() || "anonymous" });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "failed";
      if (e instanceof Error && e.name === "AbortError") push("$ cancelled", "t-amber");
      else { setErr(msg); push("$ [!] " + msg, "t-red"); }
    } finally {
      setLoading(null);
    }
  }

  async function validateBulk() {
    const items = bulk.split(/[\n,;]/).map((s) => s.trim()).filter(Boolean);
    const merged = [...new Set([...items, ...(analysis?.e164 ? [analysis.e164] : []), ...(discovery?.phones ?? []).map((p) => p.e164 || p.raw)])];
    if (merged.length === 0) { setErr("Paste numbers to validate (one per line, or comma separated)"); return; }
    setLoading("validate"); setErr(null);
    push("$ phone-validate --count " + merged.length + " (offline ITU checks)", "t-green");
    try {
      const r = await apiPost<{ results: ValidationRow[]; valid: number; possibleOnly: number; invalid: number; total: number }>("/api/phone/validate", { phones: merged.slice(0, 100), region: region || undefined });
      if (!r.ok || !r.data) { setErr(r.error || "Validation failed"); push("$ [!] " + (r.error || "failed"), "t-red"); return; }
      setValidation(r.data.results);
      push("$ [+] " + r.data.valid + " valid • " + r.data.possibleOnly + " possible-only • " + r.data.invalid + " invalid (of " + r.data.total + ")", "t-green");
      r.data.results.filter((x) => x.issue).slice(0, 6).forEach((x) => push("    " + x.input + " → " + x.issue, "t-amber"));
    } catch (e) {
      const msg = e instanceof Error ? e.message : "failed";
      setErr(msg);
      push("$ [!] " + msg, "t-red");
    } finally {
      setLoading(null);
    }
  }

  function clearAll() {
    abortRef.current?.abort();
    setAnalysis(null);
    setDiscovery(null);
    setValidation(null);
    setErr(null);
    setDetail(null);
    setFilter("");
    setPhone("");
    setDomain("");
    setBulk("");
    push("$ results cleared", "t-dim");
  }

  const discovered = discovery?.phones ?? [];
  const shown = filter
    ? discovered.filter((p) => ((p.e164 || "") + " " + p.raw + " " + (p.countryName || "") + " " + (p.numberType || "") + " " + (p.geocoding || "")).toLowerCase().includes(filter.toLowerCase()))
    : discovered;

  const exportRows = (): Array<Record<string, unknown>> => {
    if (shown.length > 0) return shown as unknown as Array<Record<string, unknown>>;
    if (validation) return validation as unknown as Array<Record<string, unknown>>;
    if (analysis) return [{ ...analysis, timezones: analysis.timezones.join("; ") } as unknown as Record<string, unknown>];
    return [];
  };

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Phone Number Intelligence</h1>
          <p className="rx-page-sub">Parse and validate numbers against offline ITU numbering metadata: country and region, number type (mobile, fixed, toll-free, premium, VoIP), E.164 / international / national / RFC3966 formats, offline geocoding, numbering-range carrier hints and timezones. Also discovers phone numbers published on a target&apos;s own public pages.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" disabled={loading === "analyze"} onClick={analyze}><i className="fa-solid fa-rotate-right" /> Refresh</button>
          <button className="rx-btn rx-btn-ghost" onClick={clearAll}><i className="fa-solid fa-broom" /> Clear Results</button>
        </div>
      </div>

      <div className="rx-alert rx-alert-info" style={{ marginBottom: 16 }}>
        <i className="fa-solid fa-user-shield" /> <strong>Privacy &amp; safety boundary:</strong> ReconX uses <em>offline</em> numbering-plan metadata and numbers the target publishes itself. It performs <strong>no</strong> subscriber identity lookup, <strong>no</strong> carrier account query, <strong>no</strong> person-level data-broker search, and never sends SMS or places calls. Carrier values are numbering-range hints (often outdated or reassigned) — not live attribution.
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div className="rx-card-title"><h3><i className="fa-solid fa-phone" style={{ color: "var(--rx-blue)", marginRight: 8 }} />Analyze a Number</h3></div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(190px,1fr))", gap: 10 }}>
          <input className="rx-input" placeholder="+44 20 7183 8750  or  +1 415 555 2671" value={phone} onChange={(e) => setPhone(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") analyze(); }} />
          <select className="rx-select" value={region} onChange={(e) => setRegion(e.target.value)}>
            {REGIONS.map((r) => <option key={r || "auto"} value={r}>{r ? "Default region: " + r : "Region: auto-detect (needs +)"}</option>)}
          </select>
          <button className="rx-btn rx-btn-primary" disabled={loading === "analyze"} onClick={analyze}>
            {loading === "analyze" ? <span className="rx-spinner" /> : <i className="fa-solid fa-magnifying-glass" />} Analyze Number
          </button>
        </div>
        <div className="rx-card-title" style={{ marginTop: 18, marginBottom: 10 }}><h3><i className="fa-solid fa-globe" style={{ color: "var(--rx-purple)", marginRight: 8 }} />Discover Numbers on a Domain</h3></div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input className="rx-input" style={{ flex: "1 1 240px" }} placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") discover(); }} />
          <button className="rx-btn rx-btn-purple" disabled={loading === "discover"} onClick={discover}>
            {loading === "discover" ? <span className="rx-spinner" /> : <i className="fa-solid fa-tower-broadcast" />} Discover Phone Numbers
          </button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>
        <div className="rx-card-title" style={{ marginTop: 18, marginBottom: 10 }}><h3><i className="fa-solid fa-list-check" style={{ color: "#6ee7b7", marginRight: 8 }} />Bulk Format Validation</h3></div>
        <textarea className="rx-input" rows={3} placeholder={"Paste numbers (max 100), one per line:\n+44 20 7183 8750\n+1 (415) 555-2671\n0049 30 123456"} value={bulk} onChange={(e) => setBulk(e.target.value)} style={{ fontFamily: "ui-monospace,monospace", fontSize: 12.5 }} />
        <div className="rx-btn-row" style={{ marginTop: 10 }}>
          <button className="rx-btn rx-btn-green" disabled={loading === "validate"} onClick={validateBulk}>
            {loading === "validate" ? <span className="rx-spinner" /> : <i className="fa-solid fa-circle-check" />} Validate Formats
          </button>
        </div>
        <div className="rx-btn-row" style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--rx-border)" }}>
          <button className="rx-btn rx-btn-ghost" disabled={!analysis && !discovery && !validation} onClick={() => downloadJson(safeFilename(phone || domain || "phone", "phone"), { analysis, discovery, validation })}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={exportRows().length === 0} onClick={() => downloadCsv(safeFilename(phone || domain || "phone", "phone"), exportRows())}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!analysis && shown.length === 0} onClick={async () => { const ok = await copyText(shown.length ? shown.map((p) => p.e164 || p.raw).join("\n") : JSON.stringify(analysis, null, 2)); setCopied(ok); setTimeout(() => setCopied(false), 1500); }}><i className="fa-solid fa-copy" /> {copied ? "Copied!" : "Copy"}</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? <div style={{ marginTop: 12 }}><div className="rx-progress"><div style={{ width: "60%" }} /></div></div> : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — phone intel" />
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Number Details</h3>
            {analysis ? (analysis.valid ? <span className="rx-badge rx-badge-green">valid</span> : analysis.possible ? <span className="rx-badge rx-badge-amber">possible only</span> : <span className="rx-badge rx-badge-red">invalid</span>) : <span className="rx-badge rx-badge-gray">idle</span>}
          </div>
          {!analysis ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Analyze a number to see full offline metadata: country, type, formats, geocoding, carrier range hint, timezones.</div>
          ) : (
            <dl className="rx-kv">
              <dt>E.164</dt><dd className="rx-mono">{analysis.e164 || "-"}</dd>
              <dt>International</dt><dd className="rx-mono">{analysis.international || "-"}</dd>
              <dt>National</dt><dd className="rx-mono">{analysis.national || "-"}</dd>
              <dt>RFC3966 (tel URI)</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{analysis.rfc3966 || "-"}</dd>
              <dt>Country</dt><dd>{analysis.countryName || "-"} {analysis.countryIso ? "(" + analysis.countryIso + ", +" + (analysis.countryCode ?? "?") + ")" : ""}</dd>
              <dt>National number</dt><dd className="rx-mono">{analysis.nationalNumber || "-"}{analysis.extension ? " ext. " + analysis.extension : ""}</dd>
              <dt>Number type</dt><dd><span className="rx-badge rx-badge-blue">{analysis.numberType}</span>{analysis.isNanpa ? <span className="rx-badge rx-badge-gray" style={{ marginLeft: 6 }}>NANPA</span> : null}</dd>
              <dt>Offline geocoding</dt><dd>{analysis.geocoding || "no geographic data for this range"}</dd>
              <dt>Carrier range hint</dt><dd>{analysis.carrierHint ? analysis.carrierHint + " (metadata only)" : "not published for this range"}</dd>
              <dt>Timezones</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{analysis.timezones.length ? analysis.timezones.join(", ") : "-"}</dd>
              <dt>Local time (approx)</dt><dd>{analysis.localTime || "-"}</dd>
              <dt>Example number</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{analysis.exampleNumber || "-"}</dd>
              <dt>Dialled from US</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{analysis.outOfCountryFormat || "-"}</dd>
              <dt>Possible reason</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{analysis.possibleReason}</dd>
            </dl>
          )}
          {analysis ? (
            <div className="rx-btn-row" style={{ marginTop: 12 }}>
              <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => setDetail(detail ? null : JSON.stringify(analysis, null, 2))}><i className="fa-solid fa-eye" /> {detail ? "Hide Details" : "View Details"}</button>
              <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => copyText(JSON.stringify(analysis, null, 2))}><i className="fa-solid fa-copy" /> Copy JSON</button>
            </div>
          ) : null}
          {detail ? <div className="rx-code" style={{ marginTop: 10 }}>{detail}</div> : null}
        </div>
      </div>

      {discovery ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title">
            <h3>Publicly Listed Numbers — {discovery.domain} ({shown.length} / {discovery.count})</h3>
            <input className="rx-input" style={{ maxWidth: 250 }} placeholder="Search number, country, type…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          <dl className="rx-kv" style={{ marginBottom: 12 }}>
            <dt>Pages scanned</dt><dd className="rx-mono" style={{ fontSize: 12 }}>{discovery.pagesFetched.join(", ") || "none reachable"}</dd>
            <dt>Pages failed</dt><dd style={{ fontSize: 12, color: "var(--rx-muted)" }}>{discovery.pagesFailed.join(", ") || "none"}</dd>
            <dt>Region hint</dt><dd>{discovery.countryHint ? discovery.countryHint + " (from hosting IP " + (discovery.countryHintSource || "?") + ")" : "not determined"}</dd>
          </dl>
          {shown.length === 0 ? (
            <div className="rx-alert rx-alert-info">No publicly listed phone numbers found on the scanned pages. This is a factual observation, not an error — many sites only expose contact forms.</div>
          ) : (
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Number (E.164)</th><th>Type</th><th>Country</th><th>Geocoding</th><th>Carrier hint</th><th>Source page</th><th></th></tr></thead>
                <tbody>
                  {shown.map((p, i) => (
                    <tr key={i}>
                      <td className="rx-mono"><strong>{p.e164 || p.raw}</strong>{p.valid ? <span className="rx-badge rx-badge-green" style={{ marginLeft: 6 }}>valid</span> : <span className="rx-badge rx-badge-amber" style={{ marginLeft: 6 }}>possible</span>}</td>
                      <td><span className="rx-badge rx-badge-blue">{p.numberType}</span></td>
                      <td>{p.countryName || p.countryIso || "-"}</td>
                      <td style={{ fontSize: 12 }}>{p.geocoding || "-"}</td>
                      <td style={{ fontSize: 12 }}>{p.carrierHint || "-"}</td>
                      <td className="rx-mono" style={{ fontSize: 11, maxWidth: 220 }}>{p.pageUrl}</td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12, marginRight: 6 }} onClick={() => copyText(p.e164 || p.raw)}>Copy</button>
                        <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => setDetail(JSON.stringify(p, null, 2))}>View Details</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {shown.length > 0 ? (
            <div className="rx-alert rx-alert-warn" style={{ marginTop: 12, fontSize: 12.5 }}>
              <i className="fa-solid fa-circle-info" /> Publicly listed direct-dial numbers expand the social-engineering (vishing) surface and can be impersonated. Verify each number is still owned by the organization — abandoned numbers can be recycled and re-registered by third parties.
            </div>
          ) : null}
        </div>
      ) : null}

      {validation ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Validation Results ({validation.length})</h3>
            <span className="rx-badge rx-badge-green">{validation.filter((v) => v.valid).length} valid</span>
          </div>
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>Input</th><th>E.164</th><th>Country</th><th>Type</th><th>Status</th><th>Issue</th></tr></thead>
              <tbody>
                {validation.map((v, i) => (
                  <tr key={i}>
                    <td className="rx-mono">{v.input}</td>
                    <td className="rx-mono">{v.e164 || "-"}</td>
                    <td>{v.countryIso || "-"}</td>
                    <td>{v.numberType}</td>
                    <td>{v.valid ? <span className="rx-badge rx-badge-green">valid</span> : v.possible ? <span className="rx-badge rx-badge-amber">possible</span> : <span className="rx-badge rx-badge-red">invalid</span>}</td>
                    <td style={{ fontSize: 12, color: v.issue ? "#fcd34d" : "var(--rx-muted)" }}>{v.issue || "—"}</td>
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
