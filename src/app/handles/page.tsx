"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiGet, apiPost, copyText, downloadCsv, downloadJson, getUsername, pushHistory, safeFilename } from "@/lib/client";

interface PlatformMeta { id: string; name: string; category: string; urlTemplate: string; reliable: boolean; note: string | null }

interface HandleResult {
  platformId: string;
  platform: string;
  category: string;
  url: string;
  status: "found" | "not_found" | "inconclusive" | "blocked" | "error";
  httpStatus: number | null;
  latencyMs: number;
  signal: string;
  note: string | null;
}

interface SearchData {
  handle: string;
  results: HandleResult[];
  counts: Record<string, number>;
  total: number;
  found: number;
  coveragePct: number;
  searchedAt: string;
  durationMs: number;
  safety: string;
}

const STATUS_BADGE: Record<string, string> = {
  found: "rx-badge-green",
  not_found: "rx-badge-gray",
  inconclusive: "rx-badge-amber",
  blocked: "rx-badge-purple",
  error: "rx-badge-red",
};

export default function HandlesPage() {
  const [handle, setHandle] = useState("");
  const [attest, setAttest] = useState(false);
  const [platforms, setPlatforms] = useState<PlatformMeta[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [activeCats, setActiveCats] = useState<string[]>([]);
  const [statusFilter, setStatusFilter] = useState("All");
  const [query, setQuery] = useState("");
  const [data, setData] = useState<SearchData | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [lines, setLines] = useState<TermLine[]>([]);
  const abortRef = useRef<AbortController | null>(null);

  function push(t: string, c?: string) {
    setLines((p) => [...p.slice(-250), { text: t, cls: c }]);
  }

  const loadCatalogue = useCallback(async () => {
    const r = await apiGet<{ platforms: PlatformMeta[]; categories: string[]; total: number; reliableCount: number }>("/api/handle/platforms");
    if (r.ok && r.data) {
      setPlatforms(r.data.platforms);
      setCategories(r.data.categories);
      setActiveCats(r.data.categories);
      push("$ handle catalogue loaded: " + r.data.total + " platforms (" + r.data.reliableCount + " with definitive detection)", "t-dim");
    } else {
      setErr(r.error || "Could not load platform catalogue");
    }
  }, []);

  useEffect(() => {
    loadCatalogue();
    push("$ handle search ready — authorized brand-protection / impersonation checks only", "t-amber");
  }, [loadCatalogue]);

  const selectedIds = platforms.filter((p) => activeCats.includes(p.category)).map((p) => p.id);

  async function search() {
    const h = handle.trim().replace(/^@+/, "");
    if (!h) { setErr("Enter a handle to check (letters, numbers, dot, underscore, hyphen)"); return; }
    if (!attest) { setErr("Tick the authorized-use attestation before searching."); return; }
    if (selectedIds.length === 0) { setErr("Select at least one platform category."); return; }

    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErr(null); setData(null);
    push("$ handle-search --handle @" + h + " --platforms " + selectedIds.length + " --user " + (getUsername() || "anonymous"), "t-green");
    push("$ requesting public profile URLs only (no personal data harvested)…", "t-blue");

    try {
      const r = await apiPost<SearchData>("/api/handle/search", { handle: h, platforms: selectedIds, attest: true }, ctrl.signal);
      if (!r.ok || !r.data) {
        setErr(r.error || "Search failed");
        push("$ [!] " + (r.error || "failed"), "t-red");
        return;
      }
      setData(r.data);
      const c = r.data.counts;
      push("$ [+] " + r.data.found + " present • " + (c.not_found ?? 0) + " absent • " + (c.inconclusive ?? 0) + " inconclusive • " + (c.blocked ?? 0) + " blocked • " + (c.error ?? 0) + " errors", "t-green");
      push("$ coverage (definitive answers): " + r.data.coveragePct + "% in " + (r.data.durationMs / 1000).toFixed(1) + "s", "t-purple");
      r.data.results.filter((x) => x.status === "found").forEach((x) => push("    FOUND  " + x.platform.padEnd(24, " ") + x.url, "t-green"));
      const blocked = r.data.results.filter((x) => x.status === "blocked");
      if (blocked.length) push("    " + blocked.length + " platform(s) blocked automated access — reported honestly, not guessed", "t-amber");
      pushHistory({
        id: String(Date.now()) + "-handle",
        target: "@" + h,
        scanType: "handle",
        label: "Handle Presence Search",
        status: "completed",
        findings: r.data.found,
        createdAt: new Date().toISOString(),
        scanId: r.scanId ?? null,
        result: r.data,
        username: getUsername() || "anonymous",
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : "request failed";
      if (e instanceof Error && e.name === "AbortError") push("$ search cancelled by operator", "t-amber");
      else { setErr(msg); push("$ [!] " + msg, "t-red"); }
    } finally {
      setLoading(false);
    }
  }

  function clearAll() {
    abortRef.current?.abort();
    setData(null); setErr(null); setQuery(""); setStatusFilter("All");
    push("$ results cleared", "t-dim");
  }

  const results = data?.results ?? [];
  const shown = results.filter((r) => {
    if (statusFilter !== "All" && r.status !== statusFilter) return false;
    if (query && !(r.platform + " " + r.category + " " + r.url + " " + r.signal).toLowerCase().includes(query.toLowerCase())) return false;
    return true;
  });
  const foundUrls = results.filter((r) => r.status === "found").map((r) => r.url);

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Handle / Username Platform Search</h1>
          <p className="rx-page-sub">Check whether a handle exists across {platforms.length} public platforms — for brand-protection, impersonation and typosquatting detection, and authorized account reviews. Only public profile URLs are requested; results are presence signals, never personal data.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" onClick={loadCatalogue}><i className="fa-solid fa-rotate-right" /> Refresh Catalogue</button>
          <button className="rx-btn rx-btn-ghost" onClick={clearAll}><i className="fa-solid fa-broom" /> Clear Results</button>
        </div>
      </div>

      <div className="rx-alert rx-alert-warn" style={{ marginBottom: 16 }}>
        <i className="fa-solid fa-user-shield" /> <strong>Authorized use only.</strong> {data?.safety ?? "Handle presence checks are intended for brand-protection, impersonation detection and authorized assessments of accounts your organization owns or is engaged to review. ReconX requests only public profile URLs, records a presence status and HTTP signal, and does not harvest names, bios, photos, follower counts or any other personal data. Do not use this to profile private individuals."} Searches are rate-limited to 6/minute and written to the audit trail with your operator username.
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <input
            className="rx-input"
            style={{ flex: "1 1 260px", maxWidth: 420 }}
            placeholder="handle to check — e.g. yourbrandname"
            value={handle}
            maxLength={40}
            onChange={(e) => setHandle(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") search(); }}
            disabled={loading}
          />
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={search}>
            {loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-magnifying-glass" />} Search Platforms ({selectedIds.length})
          </button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>

        <label style={{ display: "flex", gap: 10, alignItems: "flex-start", marginTop: 12, fontSize: 12.5, color: "#cbd5e1", cursor: "pointer" }}>
          <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} style={{ marginTop: 3 }} />
          <span>
            <strong>Authorized-use attestation:</strong> this handle belongs to my organization, is a suspected impersonator of it, or I am explicitly engaged to assess it. I will not use this to profile private individuals.
          </span>
        </label>

        <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--rx-border)" }}>
          <div style={{ fontSize: 11, letterSpacing: "0.12em", textTransform: "uppercase", color: "var(--rx-muted)", fontWeight: 800, marginBottom: 8 }}>Platform categories</div>
          <div className="rx-btn-row">
            {categories.map((c) => (
              <button
                key={c}
                className={`rx-btn ${activeCats.includes(c) ? "rx-btn-purple" : "rx-btn-ghost"}`}
                style={{ padding: "6px 12px", fontSize: 12 }}
                onClick={() => setActiveCats((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]))}
              >
                {c} ({platforms.filter((p) => p.category === c).length})
              </button>
            ))}
            <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => setActiveCats(categories)}>All</button>
            <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => setActiveCats(platforms.filter((p) => p.reliable).map((p) => p.category).filter((v, i, a) => a.indexOf(v) === i))}>Reliable only</button>
          </div>
        </div>

        <div className="rx-btn-row" style={{ marginTop: 14 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadJson(safeFilename("handle-" + data.handle, "platforms"), data)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadCsv(safeFilename("handle-" + data.handle, "platforms"), shown as unknown as Array<Record<string, unknown>>)}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={foundUrls.length === 0} onClick={async () => { const ok = await copyText(foundUrls.join("\n")); push(ok ? "$ copied " + foundUrls.length + " matching profile URL(s)" : "$ [!] clipboard unavailable", ok ? "t-green" : "t-red"); }}><i className="fa-solid fa-copy" /> Copy Matches ({foundUrls.length})</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={search}><i className="fa-solid fa-arrows-rotate" /> Re-run Search</button>
        </div>

        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? (
          <div style={{ marginTop: 12 }}>
            <div className="rx-progress"><div style={{ width: "70%" }} /></div>
            <div style={{ fontSize: 12, color: "var(--rx-muted)", marginTop: 6 }}>Querying {selectedIds.length} public platforms concurrently (6 at a time, 9s timeout each)…</div>
          </div>
        ) : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — handle presence search" />
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Summary</h3>
            {data ? <span className="rx-badge rx-badge-green">{data.found} present</span> : <span className="rx-badge rx-badge-gray">idle</span>}
          </div>
          {!data ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Run a search to see presence counts, coverage and per-platform signals.</div>
          ) : (
            <>
              <dl className="rx-kv">
                <dt>Handle</dt><dd className="rx-mono">@{data.handle}</dd>
                <dt>Platforms checked</dt><dd>{data.total}</dd>
                <dt>Present</dt><dd><strong style={{ color: "#6ee7b7" }}>{data.counts.found ?? 0}</strong></dd>
                <dt>Absent</dt><dd>{data.counts.not_found ?? 0}</dd>
                <dt>Inconclusive</dt><dd>{data.counts.inconclusive ?? 0}</dd>
                <dt>Blocked</dt><dd>{data.counts.blocked ?? 0}</dd>
                <dt>Errors</dt><dd>{data.counts.error ?? 0}</dd>
                <dt>Coverage</dt><dd>{data.coveragePct}% definitive answers</dd>
                <dt>Duration</dt><dd>{(data.durationMs / 1000).toFixed(1)}s</dd>
              </dl>
              <div className="rx-progress" style={{ marginTop: 10 }}><div style={{ width: data.coveragePct + "%" }} /></div>
            </>
          )}
        </div>
      </div>

      {data ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Results ({shown.length} / {data.total})</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <select className="rx-select" style={{ maxWidth: 180 }} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                {["All", "found", "not_found", "inconclusive", "blocked", "error"].map((s) => <option key={s} value={s}>{s === "All" ? "All statuses" : s}</option>)}
              </select>
              <input className="rx-input" style={{ maxWidth: 220 }} placeholder="Search platform or signal…" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
          </div>
          <div className="rx-table-wrap" style={{ maxHeight: 560, overflowY: "auto" }}>
            <table className="rx-table">
              <thead><tr><th>Platform</th><th>Category</th><th>Profile URL</th><th>Status</th><th>HTTP</th><th>Signal</th><th></th></tr></thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.platformId}>
                    <td><strong>{r.platform}</strong></td>
                    <td style={{ fontSize: 12, color: "var(--rx-muted)" }}>{r.category}</td>
                    <td className="rx-mono" style={{ fontSize: 11.5, maxWidth: 260 }}>
                      <a href={r.url} target="_blank" rel="noopener noreferrer nofollow" style={{ color: "var(--rx-blue)" }}>{r.url}</a>
                    </td>
                    <td><span className={`rx-badge ${STATUS_BADGE[r.status] ?? "rx-badge-gray"}`}>{r.status.replace("_", " ")}</span></td>
                    <td className="rx-mono">{r.httpStatus ?? "-"}</td>
                    <td style={{ fontSize: 12, color: "var(--rx-muted)", maxWidth: 340 }}>
                      {r.signal}
                      {r.note ? <div style={{ fontSize: 11, color: "#fcd34d", marginTop: 3 }}>{r.note}</div> : null}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12, marginRight: 6 }} onClick={() => copyText(r.url)}>Copy</button>
                      <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} onClick={() => copyText(JSON.stringify(r, null, 2))}>Details</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="rx-alert rx-alert-info" style={{ marginTop: 12, fontSize: 12.5 }}>
            <i className="fa-solid fa-circle-info" /> <strong>Inconclusive</strong> means the service renders a page regardless of handle existence (SPA/JS-gated) — no conclusion is drawn. <strong>Blocked</strong> means the platform refused automated access (403/429). Neither is reported as a match. Verify any <strong>present</strong> result manually before acting on it.
          </div>
        </div>
      ) : null}
    </div>
  );
}
