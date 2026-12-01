"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiGet, apiPost, copyText, downloadCsv, downloadJson, getUsername, pushHistory, safeFilename, timeAgo } from "@/lib/client";

interface WatchTarget {
  id: number;
  name: string;
  kind: string;
  note: string | null;
  username: string;
  lastScanAt: string | null;
  lastScanStatus: string | null;
  createdAt: string;
}

interface BulkRow {
  target: string;
  status: "pending" | "scanning" | "done" | "error" | "skipped";
  subdomains: number;
  ips: number;
  emails: number;
  risk: number | null;
  riskLevel: string;
  findings: number;
  durationMs: number;
  error: string | null;
  result: unknown;
}

export default function WatchlistPage() {
  const [items, setItems] = useState<WatchTarget[]>([]);
  const [name, setName] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [selected, setSelected] = useState<number[]>([]);
  const [bulk, setBulk] = useState<BulkRow[] | null>(null);
  const [running, setRunning] = useState(false);
  const [lines, setLines] = useState<TermLine[]>([{ text: "$ watchlist ready — saved targets are stored server-side per operator", cls: "t-dim" }]);
  const cancelRef = useRef(false);

  function push(t: string, c?: string) {
    setLines((p) => [...p.slice(-250), { text: t, cls: c }]);
  }

  const load = useCallback(async () => {
    setLoading(true);
    const r = await apiGet<WatchTarget[]>("/api/targets?user=" + encodeURIComponent(getUsername() || "anonymous"));
    if (r.ok && r.data) setItems(r.data);
    else setErr(r.error || "Failed to load watchlist");
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
    push("$ operator: " + (getUsername() || "anonymous"), "t-purple");
  }, [load]);

  async function add() {
    const t = name.trim();
    if (!t) { setErr("Enter a domain or IP to watch"); return; }
    setErr(null);
    const r = await apiPost<WatchTarget>("/api/targets", { name: t, note: note.trim() || null, username: getUsername() || "anonymous" });
    if (!r.ok) { setErr(r.error || "Failed to add target"); push("$ [!] " + (r.error || "failed"), "t-red"); return; }
    push("$ [+] watching " + r.data!.name + " (" + r.data!.kind + ")", "t-green");
    setName("");
    setNote("");
    setNotice(r.data!.name + " added to watchlist");
    setTimeout(() => setNotice(null), 3000);
    load();
  }

  async function remove(id: number, targetName: string) {
    if (!confirm('Remove "' + targetName + '" from the watchlist?')) return;
    const res = await fetch("/api/targets?id=" + id + "&user=" + encodeURIComponent(getUsername() || "anonymous"), { method: "DELETE", headers: { "X-ReconX-User": getUsername() || "anonymous" } });
    const j = (await res.json().catch(() => ({ ok: false }))) as { ok: boolean; error?: string };
    if (!j.ok) { setErr(j.error || "Delete failed"); return; }
    push("$ [-] removed " + targetName, "t-amber");
    setItems((prev) => prev.filter((x) => x.id !== id));
    setSelected((prev) => prev.filter((x) => x !== id));
  }

  function toggle(id: number) {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  const picked = selected.length > 0 ? items.filter((i) => selected.includes(i.id)) : items;

  async function bulkScan() {
    const queue = picked.filter((p) => p.kind === "domain");
    const skipped = picked.filter((p) => p.kind !== "domain");
    if (queue.length === 0) { setErr("No domain targets selected — bulk full scan works on domains."); return; }
    if (!confirm("Run a full passive reconnaissance scan on " + queue.length + " target(s)? Each takes ~10-30s and hits live public sources.")) return;

    cancelRef.current = false;
    setErr(null);
    setRunning(true);
    const rows: BulkRow[] = [
      ...queue.map((q) => ({ target: q.name, status: "pending" as const, subdomains: 0, ips: 0, emails: 0, risk: null, riskLevel: "-", findings: 0, durationMs: 0, error: null, result: null })),
      ...skipped.map((q) => ({ target: q.name, status: "skipped" as const, subdomains: 0, ips: 0, emails: 0, risk: null, riskLevel: "-", findings: 0, durationMs: 0, error: "IP targets are not eligible for full domain scan — use IP Intelligence module", result: null })),
    ];
    setBulk([...rows]);
    push("$ bulk-scan --targets " + queue.length + (skipped.length ? " --skipped " + skipped.length : ""), "t-green");

    for (let i = 0; i < queue.length; i++) {
      if (cancelRef.current) { push("$ [!] bulk scan stopped by operator after " + i + " target(s)", "t-amber"); break; }
      rows[i].status = "scanning";
      setBulk([...rows]);
      push("$ [" + (i + 1) + "/" + queue.length + "] scanning " + rows[i].target + "…", "t-blue");
      const r = await apiPost("/api/scan/full", { target: rows[i].target });
      if (!r.ok || !r.data) {
        rows[i].status = "error";
        rows[i].error = r.error || "scan failed";
        push("$ [!] " + rows[i].target + ": " + (r.error || "failed"), "t-red");
      } else {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const d = r.data as any;
        rows[i].status = "done";
        rows[i].result = d;
        rows[i].subdomains = d?.subdomains?.count ?? 0;
        rows[i].ips = (d?.domain?.ips ?? []).length;
        rows[i].emails = d?.emails?.count ?? 0;
        rows[i].risk = d?.exposure?.riskScore ?? null;
        rows[i].riskLevel = d?.exposure?.riskLevel ?? "-";
        rows[i].findings = (d?.exposure?.findings ?? []).length;
        rows[i].durationMs = r.durationMs ?? 0;
        push("$ [+] " + rows[i].target + " → subs=" + rows[i].subdomains + " ips=" + rows[i].ips + " emails=" + rows[i].emails + " risk=" + rows[i].risk + "/100 (" + rows[i].riskLevel + ")", "t-green");
        pushHistory({ id: String(Date.now()) + "-bulk-" + i, target: rows[i].target, scanType: "full", label: "Bulk Full Scan", status: "completed", findings: rows[i].findings, createdAt: new Date().toISOString(), scanId: r.scanId ?? null, result: d, username: getUsername() || "anonymous" });
      }
      setBulk([...rows]);
    }
    setRunning(false);
    push("$ bulk scan finished — export results or open Reports to assemble a document", "t-purple");
    load();
  }

  function exportBulk() {
    if (!bulk) return;
    downloadCsv(safeFilename("bulk-" + (getUsername() || "anon"), "results"), bulk.map((b) => ({ target: b.target, status: b.status, subdomains: b.subdomains, ips: b.ips, emails: b.emails, riskScore: b.risk, riskLevel: b.riskLevel, findings: b.findings, durationMs: b.durationMs, error: b.error })));
  }

  const doneCount = bulk ? bulk.filter((b) => b.status === "done" || b.status === "error" || b.status === "skipped").length : 0;
  const totalBulk = bulk?.length ?? 0;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Watchlist &amp; Bulk Scanning</h1>
          <p className="rx-page-sub">Save targets for repeat assessments, then run a full passive reconnaissance sweep across all of them at once. Saved targets are stored server-side and attributed to your operator username.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" onClick={load} disabled={loading}><i className="fa-solid fa-rotate-right" /> Refresh</button>
          <button className="rx-btn rx-btn-ghost" disabled={items.length === 0} onClick={() => copyText(items.map((i) => i.name).join("\n"))}><i className="fa-solid fa-copy" /> Copy Targets</button>
        </div>
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div className="rx-card-title"><h3><i className="fa-solid fa-star" style={{ color: "var(--rx-amber)", marginRight: 8 }} />Add Target</h3><span className="rx-badge rx-badge-purple"><i className="fa-solid fa-user" style={{ fontSize: 10 }} /> {getUsername() || "anonymous"}</span></div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))", gap: 10 }}>
          <input className="rx-input" placeholder="example.com or 8.8.8.8" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
          <input className="rx-input" placeholder="Note (optional) — e.g. production edge" value={note} onChange={(e) => setNote(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") add(); }} />
          <button className="rx-btn rx-btn-primary" onClick={add}><i className="fa-solid fa-plus" /> Add to Watchlist</button>
        </div>
        <div className="rx-btn-row" style={{ marginTop: 12 }}>
          <button className="rx-btn rx-btn-purple" disabled={running || picked.length === 0} onClick={bulkScan}>
            {running ? <span className="rx-spinner" /> : <i className="fa-solid fa-layer-group" />} Bulk Full Scan ({picked.length})
          </button>
          {running ? <button className="rx-btn rx-btn-danger" onClick={() => { cancelRef.current = true; }}><i className="fa-solid fa-stop" /> Stop After Current</button> : null}
          {selected.length > 0 ? <button className="rx-btn rx-btn-ghost" onClick={() => setSelected([])}>Clear Selection</button> : null}
          <button className="rx-btn rx-btn-ghost" disabled={!bulk} onClick={exportBulk}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={!bulk} onClick={() => bulk && downloadJson(safeFilename("bulk", "results"), bulk.map((b) => ({ target: b.target, status: b.status, summary: { subdomains: b.subdomains, ips: b.ips, emails: b.emails, risk: b.risk, riskLevel: b.riskLevel, findings: b.findings }, result: b.result })))}><i className="fa-solid fa-download" /> Export JSON</button>
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {notice ? <div className="rx-alert rx-alert-ok" style={{ marginTop: 12 }}>{notice}</div> : null}
        {running || totalBulk > 0 ? (
          <div style={{ marginTop: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "var(--rx-muted)", marginBottom: 6 }}>
              <span>{running ? "Bulk scan in progress…" : "Bulk scan finished"}</span>
              <span>{doneCount}/{totalBulk}</span>
            </div>
            <div className="rx-progress"><div style={{ width: totalBulk ? Math.round((doneCount / totalBulk) * 100) + "%" : "0%" }} /></div>
          </div>
        ) : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — watchlist / bulk" />
        <div className="rx-card">
          <div className="rx-card-title"><h3>Saved Targets ({items.length})</h3>{loading ? <span className="rx-spinner" /> : <span className="rx-badge rx-badge-gray">{selected.length} selected</span>}</div>
          {items.length === 0 ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No saved targets yet. Add domains or IPs above — then bulk scan them.</div>
          ) : (
            <div style={{ maxHeight: 320, overflowY: "auto" }}>
              <div className="rx-table-wrap">
                <table className="rx-table">
                  <thead><tr><th></th><th>Target</th><th>Kind</th><th>Last Scan</th><th></th></tr></thead>
                  <tbody>
                    {items.map((i) => (
                      <tr key={i.id}>
                        <td><input type="checkbox" checked={selected.includes(i.id)} onChange={() => toggle(i.id)} /></td>
                        <td className="rx-mono"><strong>{i.name}</strong>{i.note ? <div style={{ color: "var(--rx-muted)", fontSize: 11 }}>{i.note}</div> : null}</td>
                        <td><span className={`rx-badge ${i.kind === "ip" ? "rx-badge-blue" : "rx-badge-purple"}`}>{i.kind}</span></td>
                        <td style={{ fontSize: 12, color: "var(--rx-muted)" }}>{i.lastScanAt ? timeAgo(i.lastScanAt) : "never"}</td>
                        <td><button className="rx-btn rx-btn-danger" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => remove(i.id, i.name)}><i className="fa-solid fa-trash" /></button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>

      {bulk ? (
        <div className="rx-card">
          <div className="rx-card-title"><h3>Bulk Results</h3><span className="rx-badge rx-badge-blue">{bulk.filter((b) => b.status === "done").length} completed</span></div>
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>Target</th><th>Status</th><th>Subdomains</th><th>IPs</th><th>Emails</th><th>Risk</th><th>Findings</th><th>Time</th><th></th></tr></thead>
              <tbody>
                {bulk.map((b, i) => (
                  <tr key={i}>
                    <td className="rx-mono"><strong>{b.target}</strong></td>
                    <td>{b.status === "done" ? <span className="rx-badge rx-badge-green">done</span> : b.status === "scanning" ? <span className="rx-badge rx-badge-amber">scanning…</span> : b.status === "error" ? <span className="rx-badge rx-badge-red">error</span> : b.status === "skipped" ? <span className="rx-badge rx-badge-gray">skipped</span> : <span className="rx-badge rx-badge-blue">pending</span>}</td>
                    <td>{b.subdomains || "-"}</td>
                    <td>{b.ips || "-"}</td>
                    <td>{b.emails || "-"}</td>
                    <td>{b.risk !== null ? <span className={`rx-badge ${b.riskLevel === "High" ? "rx-badge-red" : b.riskLevel === "Medium" ? "rx-badge-amber" : "rx-badge-green"}`}>{b.risk}/100 {b.riskLevel}</span> : "-"}</td>
                    <td>{b.findings || "-"}</td>
                    <td style={{ color: "var(--rx-muted)", fontSize: 12 }}>{b.durationMs ? (b.durationMs / 1000).toFixed(1) + "s" : "-"}</td>
                    <td>{b.error ? <span style={{ color: "#fda4af", fontSize: 11 }}>{b.error.slice(0, 60)}</span> : b.result ? <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => downloadJson(safeFilename(b.target, "full"), b.result)}><i className="fa-solid fa-download" /></button> : null}</td>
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
