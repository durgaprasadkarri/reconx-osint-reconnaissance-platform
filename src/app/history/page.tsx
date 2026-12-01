"use client";

import { useCallback, useEffect, useState } from "react";
import { clearHistory, deleteHistoryEntry, downloadCsv, downloadJson, getUsername, loadHistory, timeAgo } from "@/lib/client";
import type { HistoryEntry } from "@/lib/client";

interface ServerScan {
  id: number;
  target: string;
  username: string;
  scanType: string;
  status: string;
  findings: number;
  subdomains: number;
  ips: number;
  emails: number;
  createdAt: string;
}

interface AuditRow { id: number; username: string; action: string; detail: string | null; createdAt: string }

export default function HistoryPage() {
  const [entries, setEntries] = useState<HistoryEntry[]>([]);
  const [server, setServer] = useState<ServerScan[]>([]);
  const [auditRows, setAuditRows] = useState<AuditRow[]>([]);
  const [filter, setFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("All");
  const [tab, setTab] = useState<"server" | "local" | "audit">("server");
  const [selected, setSelected] = useState<HistoryEntry | null>(null);
  const [selectedServer, setSelectedServer] = useState<ServerScan | null>(null);
  const [selectedData, setSelectedData] = useState<unknown>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const me = getUsername() || "anonymous";

  const loadAll = useCallback(async () => {
    setBusy("load");
    setErr(null);
    setEntries(loadHistory());
    const [s, a] = await Promise.all([
      fetch("/api/scans?limit=100", { headers: { "X-ReconX-User": me } }).then((r) => r.json()).catch(() => ({ ok: false })),
      fetch("/api/audit?limit=60", { headers: { "X-ReconX-User": me } }).then((r) => r.json()).catch(() => ({ ok: false })),
    ]);
    if (s.ok && Array.isArray(s.data)) setServer(s.data as ServerScan[]);
    else setErr(s.error || "Could not load server scans");
    if (a.ok && Array.isArray(a.data)) setAuditRows(a.data as AuditRow[]);
    setBusy(null);
  }, [me]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  function flash(msg: string) {
    setNotice(msg);
    setTimeout(() => setNotice(null), 4000);
  }

  function handleClearLocal() {
    if (!confirm("Clear all browser-local scan history for this browser? This cannot be undone. (Server-side records are kept.)")) return;
    clearHistory();
    setEntries([]);
    setSelected(null);
    flash("Browser-local history cleared.");
  }

  function handleDeleteLocal(id: string) {
    if (!confirm("Delete this local history entry?")) return;
    setEntries(deleteHistoryEntry(id));
    if (selected?.id === id) setSelected(null);
  }

  async function handleDeleteServer(id: number, target: string) {
    if (!confirm('Permanently delete server scan #' + id + ' ("' + target + '")?')) return;
    setBusy("del-" + id);
    const res = await fetch("/api/scans/" + id + "?user=" + encodeURIComponent(me), { method: "DELETE", headers: { "X-ReconX-User": me } });
    const j = (await res.json().catch(() => ({ ok: false, error: "request failed" }))) as { ok: boolean; error?: string };
    setBusy(null);
    if (!j.ok) { setErr(j.error || "Delete failed"); return; }
    setServer((prev) => prev.filter((x) => x.id !== id));
    if (selectedServer?.id === id) { setSelectedServer(null); setSelectedData(null); }
    flash("Deleted scan #" + id + ".");
    loadAll();
  }

  async function handleClearMine() {
    const word = "DELETE";
    const typed = prompt('This permanently deletes ALL server-side scans and saved targets belonging to "' + me + '", plus your browser-local history.\n\nType ' + word + " to confirm:");
    if (typed !== word) { if (typed !== null) flash("Cancelled — confirmation word did not match."); return; }
    setBusy("clear-mine");
    const res = await fetch("/api/scans/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-ReconX-User": me },
      body: JSON.stringify({ scope: "mine", what: "all", username: me }),
    });
    const j = (await res.json().catch(() => ({ ok: false, error: "request failed" }))) as { ok: boolean; error?: string; message?: string };
    clearHistory();
    setEntries([]);
    setBusy(null);
    if (!j.ok) { setErr(j.error || "Clear failed"); return; }
    flash(j.message || "Your data was deleted.");
    loadAll();
  }

  async function handleClearAll() {
    const typed = prompt("DANGER: this deletes EVERY operator's stored scans and saved targets across the whole platform.\n\nType DELETE-ALL to confirm:");
    if (typed !== "DELETE-ALL") { if (typed !== null) flash("Cancelled — confirmation did not match."); return; }
    setBusy("clear-all");
    const res = await fetch("/api/scans/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-ReconX-User": me },
      body: JSON.stringify({ scope: "all", what: "all", confirm: true, username: me }),
    });
    const j = (await res.json().catch(() => ({ ok: false, error: "request failed" }))) as { ok: boolean; error?: string; message?: string };
    setBusy(null);
    if (!j.ok) { setErr(j.error || "Clear failed"); return; }
    flash(j.message || "All platform data deleted.");
    loadAll();
  }

  async function openServer(s: ServerScan) {
    setSelectedServer(s);
    setSelectedData(null);
    const res = await fetch("/api/scans/" + s.id, { headers: { "X-ReconX-User": me } });
    const j = (await res.json().catch(() => ({ ok: false }))) as { ok: boolean; data?: { result: unknown } };
    setSelectedData(j.ok && j.data ? j.data.result : null);
  }

  const types = ["All", ...new Set(server.map((e) => e.scanType))];
  const shownServer = server.filter((e) => (typeFilter === "All" || e.scanType === typeFilter) && (!filter || (e.target + " " + e.username + " " + e.scanType).toLowerCase().includes(filter.toLowerCase())));
  const shownLocal = entries.filter((e) => (typeFilter === "All" || e.scanType === typeFilter) && (!filter || (e.target + " " + e.label + " " + (e.username || "")).toLowerCase().includes(filter.toLowerCase())));

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Scan History &amp; Data Management</h1>
          <p className="rx-page-sub">Server-side scans are stored in PostgreSQL and attributed to your operator username. Browser-local history lives only in this browser. Delete individual records, or wipe your own data — every destructive action is written to the audit trail.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" onClick={loadAll} disabled={busy === "load"}>{busy === "load" ? <span className="rx-spinner" /> : <i className="fa-solid fa-rotate-right" />} Refresh</button>
          <button className="rx-btn rx-btn-ghost" disabled={shownServer.length === 0} onClick={() => downloadCsv("reconx-server-scans", shownServer as unknown as Array<Record<string, unknown>>)}><i className="fa-solid fa-file-csv" /> Export CSV</button>
        </div>
      </div>

      <div className="rx-card" style={{ marginBottom: 16, borderColor: "rgba(251,113,133,0.3)" }}>
        <div className="rx-card-title">
          <h3><i className="fa-solid fa-trash-can" style={{ color: "#fb7185", marginRight: 8 }} />Delete Data</h3>
          <span className="rx-badge rx-badge-purple"><i className="fa-solid fa-user" style={{ fontSize: 10 }} /> {me}</span>
        </div>
        <div className="rx-btn-row">
          <button className="rx-btn rx-btn-danger" disabled={entries.length === 0} onClick={handleClearLocal}>
            <i className="fa-solid fa-broom" /> Clear Browser History ({entries.length})
          </button>
          <button className="rx-btn rx-btn-danger" disabled={busy === "clear-mine"} onClick={handleClearMine}>
            {busy === "clear-mine" ? <span className="rx-spinner" /> : <i className="fa-solid fa-user-slash" />} Delete All My Data
          </button>
          <button className="rx-btn rx-btn-danger" disabled={busy === "clear-all"} onClick={handleClearAll}>
            {busy === "clear-all" ? <span className="rx-spinner" /> : <i className="fa-solid fa-explosion" />} Delete All Platform Data
          </button>
        </div>
        <div className="rx-alert rx-alert-warn" style={{ marginTop: 12, fontSize: 12.5 }}>
          <strong>Delete All My Data</strong> removes your stored scans + watchlist targets on the server and this browser&apos;s local history (confirmation word required). <strong>Delete All Platform Data</strong> is unrestricted and intended for lab resets only. Both actions are logged in the audit trail below.
        </div>
        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 10 }}>{err}</div> : null}
        {notice ? <div className="rx-alert rx-alert-ok" style={{ marginTop: 10 }}>{notice}</div> : null}
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <div className="rx-btn-row">
            {(["server", "local", "audit"] as const).map((t) => (
              <button key={t} className={`rx-btn ${tab === t ? "rx-btn-primary" : "rx-btn-ghost"}`} onClick={() => setTab(t)}>
                {t === "server" ? "Server Scans (" + server.length + ")" : t === "local" ? "Browser History (" + entries.length + ")" : "Audit Trail (" + auditRows.length + ")"}
              </button>
            ))}
          </div>
          {tab !== "audit" ? (
            <>
              <input className="rx-input" style={{ flex: "1 1 200px" }} placeholder="Search target, username or type…" value={filter} onChange={(e) => setFilter(e.target.value)} />
              <select className="rx-select" style={{ maxWidth: 180 }} value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
                {types.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </>
          ) : null}
        </div>
      </div>

      {tab === "server" ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title"><h3>Server-Side Scans ({shownServer.length})</h3><span className="rx-badge rx-badge-blue">PostgreSQL</span></div>
          {shownServer.length === 0 ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No server scans recorded yet. Run any module — results are persisted here automatically.</div>
          ) : (
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>ID</th><th>Target</th><th>Username</th><th>Type</th><th>Date</th><th>Findings</th><th>Assets</th><th>Status</th><th></th></tr></thead>
                <tbody>
                  {shownServer.map((s) => (
                    <tr key={s.id}>
                      <td className="rx-mono">#{s.id}</td>
                      <td className="rx-mono"><strong>{s.target}</strong></td>
                      <td><span className="rx-badge rx-badge-purple"><i className="fa-solid fa-user" style={{ fontSize: 10 }} /> {s.username}</span></td>
                      <td><span className="rx-badge rx-badge-blue">{s.scanType}</span></td>
                      <td style={{ whiteSpace: "nowrap", fontSize: 12 }}>{new Date(s.createdAt).toLocaleString()}<div style={{ color: "var(--rx-muted)" }}>{timeAgo(s.createdAt)}</div></td>
                      <td><strong>{s.findings}</strong></td>
                      <td style={{ fontSize: 12, color: "var(--rx-muted)" }}>{s.subdomains ? s.subdomains + " subs · " : ""}{s.ips ? s.ips + " ips · " : ""}{s.emails ? s.emails + " emails" : ""}{!s.subdomains && !s.ips && !s.emails ? "—" : ""}</td>
                      <td><span className={`rx-badge ${s.status === "completed" ? "rx-badge-green" : s.status === "failed" ? "rx-badge-red" : "rx-badge-amber"}`}>{s.status}</span></td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12, marginRight: 6 }} onClick={() => openServer(s)}>View Details</button>
                        <button className="rx-btn rx-btn-danger" style={{ padding: "4px 10px", fontSize: 12 }} disabled={busy === "del-" + s.id} onClick={() => handleDeleteServer(s.id, s.target)}>
                          {busy === "del-" + s.id ? <span className="rx-spinner" /> : <i className="fa-solid fa-trash" />}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {tab === "local" ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title"><h3>Browser-Local History ({shownLocal.length})</h3><span className="rx-badge rx-badge-gray">localStorage</span></div>
          {shownLocal.length === 0 ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No local history in this browser.</div>
          ) : (
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Target</th><th>Username</th><th>Type</th><th>Date</th><th>Findings</th><th>Status</th><th></th></tr></thead>
                <tbody>
                  {shownLocal.map((e) => (
                    <tr key={e.id}>
                      <td className="rx-mono"><strong>{e.target}</strong><div style={{ color: "var(--rx-muted)", fontSize: 11 }}>{e.label}</div></td>
                      <td><span className="rx-badge rx-badge-gray">{e.username || "anonymous"}</span></td>
                      <td><span className="rx-badge rx-badge-purple">{e.scanType}</span></td>
                      <td style={{ whiteSpace: "nowrap", fontSize: 12 }}>{new Date(e.createdAt).toLocaleString()}<div style={{ color: "var(--rx-muted)" }}>{timeAgo(e.createdAt)}</div></td>
                      <td><strong>{e.findings}</strong></td>
                      <td><span className={`rx-badge ${e.status === "completed" ? "rx-badge-green" : "rx-badge-amber"}`}>{e.status}</span></td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12, marginRight: 6 }} onClick={() => { setSelected(e); setSelectedData(e.result); setSelectedServer(null); }}>Reopen</button>
                        <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12, marginRight: 6 }} onClick={() => downloadJson("reconx-" + e.target + "-" + e.scanType, e.result)}><i className="fa-solid fa-download" /></button>
                        <button className="rx-btn rx-btn-danger" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => handleDeleteLocal(e.id)}><i className="fa-solid fa-trash" /></button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {tab === "audit" ? (
        <div className="rx-card" style={{ marginBottom: 16 }}>
          <div className="rx-card-title"><h3>Audit Trail ({auditRows.length})</h3><span className="rx-badge rx-badge-amber">destructive &amp; data actions</span></div>
          {auditRows.length === 0 ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No recorded actions yet. Deletions, watchlist changes and data wipes appear here with operator and timestamp.</div>
          ) : (
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>When</th><th>Operator</th><th>Action</th><th>Detail</th></tr></thead>
                <tbody>
                  {auditRows.map((a) => (
                    <tr key={a.id}>
                      <td style={{ whiteSpace: "nowrap", fontSize: 12 }}>{new Date(a.createdAt).toLocaleString()}</td>
                      <td><span className="rx-badge rx-badge-purple">{a.username}</span></td>
                      <td><span className={`rx-badge ${a.action.includes("clear_all") ? "rx-badge-red" : a.action.includes("delete") || a.action.includes("clear") ? "rx-badge-amber" : "rx-badge-blue"}`}>{a.action}</span></td>
                      <td className="rx-mono" style={{ fontSize: 11.5, color: "var(--rx-muted)" }}>{a.detail || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {selected || selectedServer ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>{selected ? selected.label + " — " + selected.target : "Server scan #" + selectedServer!.id + " — " + selectedServer!.target}</h3>
            <div className="rx-btn-row">
              <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => downloadJson("reconx-" + (selected?.target || selectedServer!.target), selectedData ?? selected?.result)}><i className="fa-solid fa-download" /> Export JSON</button>
              <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => { setSelected(null); setSelectedServer(null); setSelectedData(null); }}>Close</button>
            </div>
          </div>
          <dl className="rx-kv" style={{ marginBottom: 12 }}>
            <dt>Date</dt><dd>{new Date(selected ? selected.createdAt : selectedServer!.createdAt).toLocaleString()}</dd>
            <dt>Username</dt><dd>{selected ? (selected.username || "anonymous") : selectedServer!.username}</dd>
            <dt>Type</dt><dd>{selected ? selected.scanType : selectedServer!.scanType}</dd>
            <dt>Status</dt><dd>{selected ? selected.status : selectedServer!.status}</dd>
            <dt>Findings</dt><dd>{selected ? selected.findings : selectedServer!.findings}</dd>
          </dl>
          <div className="rx-code">{JSON.stringify(selectedData ?? selected?.result, null, 2).slice(0, 12000)}</div>
        </div>
      ) : null}
    </div>
  );
}
