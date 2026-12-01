"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiGet, apiPost, copyText, downloadCsv, downloadJson, getUsername, pushHistory, safeFilename } from "@/lib/client";

interface SourceMeta { id: string; name: string; category: string; kind: string; bestEffort: boolean; note: string | null }

interface Fingerprint {
  sha256: string;
  bytes: number;
  format: string | null;
  width: number | null;
  height: number | null;
  aHash: string | null;
  dHash: string | null;
  avgBrightness: number | null;
}

interface PhotoRow {
  sourceId: string;
  platform: string;
  category: string;
  status: "image_found" | "no_image" | "no_account" | "blocked" | "error";
  profileUrl: string;
  imageUrl: string | null;
  fingerprint: Fingerprint | null;
  similarityPct: number | null;
  verdict: string | null;
  signal: string;
  note: string | null;
  latencyMs: number;
}

interface SearchData {
  handle: string;
  reference: { supplied: boolean } & Partial<Fingerprint>;
  results: PhotoRow[];
  counts: Record<string, number>;
  matches: number;
  imagesFound: number;
  total: number;
  durationMs: number;
  safety: string;
}

const STATUS_BADGE: Record<string, string> = {
  image_found: "rx-badge-green",
  no_image: "rx-badge-gray",
  no_account: "rx-badge-blue",
  blocked: "rx-badge-purple",
  error: "rx-badge-red",
};

const STATUS_LABEL: Record<string, string> = {
  image_found: "image found",
  no_image: "no image",
  no_account: "no account",
  blocked: "blocked",
  error: "error",
};

const MAX_REF_BYTES = 6 * 1024 * 1024;

export default function PhotoMatchPage() {
  const [handle, setHandle] = useState("");
  const [attest, setAttest] = useState(false);
  const [sources, setSources] = useState<SourceMeta[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [activeCats, setActiveCats] = useState<string[]>([]);
  const [skipBestEffort, setSkipBestEffort] = useState(false);
  const [refDataUrl, setRefDataUrl] = useState<string | null>(null);
  const [refName, setRefName] = useState<string | null>(null);
  const [refSize, setRefSize] = useState<number | null>(null);
  const [data, setData] = useState<SearchData | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("All");
  const [query, setQuery] = useState("");
  const [lines, setLines] = useState<TermLine[]>([]);
  const abortRef = useRef<AbortController | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  function push(t: string, c?: string) { setLines((p) => [...p.slice(-250), { text: t, cls: c }]); }

  const loadCatalogue = useCallback(async () => {
    const r = await apiGet<{ sources: SourceMeta[]; categories: string[]; total: number; reliableCount: number }>("/api/photo/sources");
    if (r.ok && r.data) {
      setSources(r.data.sources);
      setCategories(r.data.categories);
      setActiveCats(r.data.categories);
      push("$ photo source catalogue: " + r.data.total + " platforms expose a public profile image (" + r.data.reliableCount + " primary sources)", "t-dim");
    } else {
      setErr(r.error || "Could not load the photo source catalogue");
    }
  }, []);

  useEffect(() => {
    loadCatalogue();
    push("$ photo match ready — public profile images only, reduced to fingerprints", "t-amber");
    push("$ no reverse-image web search • no facial recognition • no person identification", "t-dim");
  }, [loadCatalogue]);

  const selectedIds = sources
    .filter((s) => activeCats.includes(s.category) && (!skipBestEffort || !s.bestEffort))
    .map((s) => s.id);

  function onPickReference(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setErr(null);
    if (!/^image\/(png|jpeg|jpg|webp|gif|avif)$/i.test(file.type)) {
      setErr("Reference image must be PNG, JPEG, WEBP, GIF or AVIF");
      if (fileRef.current) fileRef.current.value = "";
      return;
    }
    if (file.size > MAX_REF_BYTES) {
      setErr("Reference image must be under 6MB (yours is " + (file.size / 1024 / 1024).toFixed(1) + "MB)");
      if (fileRef.current) fileRef.current.value = "";
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => setErr("Could not read the reference image");
    reader.onload = () => {
      const url = String(reader.result || "");
      setRefDataUrl(url);
      setRefName(file.name);
      setRefSize(file.size);
      push("$ reference image attached: " + file.name + " (" + Math.round(file.size / 1024) + "KB) — sent as original bytes for exact-match comparison", "t-green");
    };
    reader.readAsDataURL(file);
    if (fileRef.current) fileRef.current.value = "";
  }

  function clearReference() {
    setRefDataUrl(null); setRefName(null); setRefSize(null);
    push("$ reference image removed — search will report presence only", "t-amber");
  }

  async function search() {
    const h = handle.trim().replace(/^@+/, "");
    if (!h) { setErr("Enter a handle to check"); return; }
    if (!attest) { setErr("Tick the authorized-use attestation before searching."); return; }
    if (selectedIds.length === 0) { setErr("Select at least one source category."); return; }

    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true); setErr(null); setData(null);
    push("$ photo-match --handle @" + h + " --sources " + selectedIds.length + (refDataUrl ? " --reference " + (refName || "image") : "") + " --user " + (getUsername() || "anonymous"), "t-green");

    try {
      const r = await apiPost<SearchData>("/api/photo/search", { handle: h, sources: selectedIds, reference: refDataUrl ?? undefined, attest: true }, ctrl.signal);
      if (!r.ok || !r.data) {
        setErr(r.error || "Search failed");
        push("$ [!] " + (r.error || "failed"), "t-red");
        return;
      }
      setData(r.data);
      const c = r.data.counts;
      push("$ [+] profile images: " + r.data.imagesFound + "/" + r.data.total + " • no account: " + (c.no_account ?? 0) + " • no image: " + (c.no_image ?? 0) + " • blocked: " + (c.blocked ?? 0) + " • errors: " + (c.error ?? 0), "t-green");
      if (r.data.reference.supplied) {
        push("$ [+] reference supplied → " + r.data.matches + " platform(s) at ≥85% perceptual similarity", r.data.matches ? "t-amber" : "t-blue");
        r.data.results.filter((x) => x.similarityPct !== null && x.similarityPct >= 85).forEach((x) => push("    MATCH " + x.platform.padEnd(22, " ") + x.similarityPct + "%  " + (x.verdict || ""), "t-amber"));
      }
      r.data.results.filter((x) => x.fingerprint).forEach((x) => push("    image " + x.platform.padEnd(22, " ") + (x.fingerprint!.format || "?") + " " + (x.fingerprint!.width || "?") + "x" + (x.fingerprint!.height || "?") + " sha256:" + x.fingerprint!.sha256.slice(0, 12) + (x.similarityPct !== null ? " sim:" + x.similarityPct + "%" : ""), "t-dim"));
      push("$ completed in " + (r.data.durationMs / 1000).toFixed(1) + "s — images were fingerprinted server-side, never stored", "t-purple");
      pushHistory({
        id: String(Date.now()) + "-photo",
        target: "@" + h,
        scanType: "photo",
        label: "Photo Match Search",
        status: "completed",
        findings: r.data.matches,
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
    if (query && !(r.platform + " " + r.category + " " + (r.verdict || "") + " " + r.signal).toLowerCase().includes(query.toLowerCase())) return false;
    return true;
  });
  const matchRows = results.filter((r) => r.similarityPct !== null && r.similarityPct >= 85);
  const imageRows = results.filter((r) => r.fingerprint);

  function exportCsvRows(): Array<Record<string, unknown>> {
    return shown.map((r) => ({
      platform: r.platform,
      category: r.category,
      status: r.status,
      similarityPct: r.similarityPct,
      verdict: r.verdict,
      imageUrl: r.imageUrl,
      profileUrl: r.profileUrl,
      format: r.fingerprint?.format ?? "",
      width: r.fingerprint?.width ?? "",
      height: r.fingerprint?.height ?? "",
      bytes: r.fingerprint?.bytes ?? "",
      sha256: r.fingerprint?.sha256 ?? "",
      dHash: r.fingerprint?.dHash ?? "",
      aHash: r.fingerprint?.aHash ?? "",
      latencyMs: r.latencyMs,
      signal: r.signal,
      note: r.note ?? "",
    }));
  }

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Photo Match Across Platforms</h1>
          <p className="rx-page-sub">Fetch the <strong>public profile image</strong> of an attested handle on {sources.length} platforms, fingerprint each one (SHA-256, dimensions, average + difference perceptual hashes) and — if you supply your own brand mark — report similarity so logo reuse and impersonation stand out.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" onClick={loadCatalogue}><i className="fa-solid fa-rotate-right" /> Refresh Sources</button>
          <button className="rx-btn rx-btn-ghost" onClick={clearAll}><i className="fa-solid fa-broom" /> Clear Results</button>
        </div>
      </div>

      <div className="rx-alert rx-alert-warn" style={{ marginBottom: 16 }}>
        <i className="fa-solid fa-user-shield" /> <strong>Authorized use only.</strong> {data?.safety ?? "Photo Match retrieves only the PUBLIC profile image of the handle you attest you own or are engaged to assess, and reduces it to a fingerprint (SHA-256, dimensions, perceptual hash). ReconX performs no reverse-image search of the open web, no facial recognition, no person identification, and no data-broker or paid-lookup queries. Images are never stored server-side."} Searches are limited to 5/minute and written to the audit trail with your operator username.
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <input className="rx-input" style={{ flex: "1 1 240px", maxWidth: 380 }} placeholder="handle — e.g. yourbrandname" value={handle} maxLength={40} onChange={(e) => setHandle(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") search(); }} disabled={loading} />
          <button className="rx-btn rx-btn-primary" disabled={loading} onClick={search}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-image" />} Search Platform Photos ({selectedIds.length})</button>
          {loading ? <button className="rx-btn rx-btn-danger" onClick={() => abortRef.current?.abort()}><i className="fa-solid fa-stop" /> Stop</button> : null}
        </div>

        <label style={{ display: "flex", gap: 10, alignItems: "flex-start", marginTop: 12, fontSize: 12.5, color: "#cbd5e1", cursor: "pointer" }}>
          <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} style={{ marginTop: 3 }} />
          <span><strong>Authorized-use attestation:</strong> this handle belongs to my organization, is a suspected impersonator of it, or is explicitly in scope of my engagement. I will not use this to identify or profile private individuals.</span>
        </label>

        <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--rx-border)" }}>
          <div style={{ fontSize: 11, letterSpacing: "0.12em", textTransform: "uppercase", color: "var(--rx-muted)", fontWeight: 800, marginBottom: 8 }}>Reference image (optional — your own logo/avatar)</div>
          <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
            {refDataUrl ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={refDataUrl} alt="Reference brand mark" style={{ width: 64, height: 64, objectFit: "cover", borderRadius: 12, border: "1px solid rgba(56,189,248,0.45)" }} />
            ) : (
              <div style={{ width: 64, height: 64, borderRadius: 12, border: "1px dashed rgba(148,163,184,0.4)", display: "grid", placeItems: "center", color: "var(--rx-muted)" }}><i className="fa-solid fa-image" /></div>
            )}
            <div className="rx-btn-row">
              <button className="rx-btn rx-btn-ghost" onClick={() => fileRef.current?.click()}><i className="fa-solid fa-upload" /> {refDataUrl ? "Replace Image" : "Upload Reference"}</button>
              <button className="rx-btn rx-btn-danger" disabled={!refDataUrl} onClick={clearReference}><i className="fa-solid fa-xmark" /> Remove</button>
            </div>
            <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/webp,image/gif,image/avif" style={{ display: "none" }} onChange={onPickReference} />
            <div style={{ fontSize: 11.5, color: "var(--rx-muted)", maxWidth: 460 }}>
              {refName ? <span style={{ color: "#6ee7b7" }}>{refName} · {refSize ? Math.round(refSize / 1024) + "KB" : ""} · compared by exact bytes + perceptual hash</span> : "PNG/JPEG/WEBP/GIF/AVIF up to 6MB. Sent as original bytes so identical files are detected exactly; similar artwork is matched perceptually. The reference is fingerprinted and discarded — never stored."}
            </div>
          </div>
        </div>

        <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--rx-border)" }}>
          <div style={{ fontSize: 11, letterSpacing: "0.12em", textTransform: "uppercase", color: "var(--rx-muted)", fontWeight: 800, marginBottom: 8 }}>Sources</div>
          <div className="rx-btn-row">
            {categories.map((c) => (
              <button key={c} className={`rx-btn ${activeCats.includes(c) ? "rx-btn-purple" : "rx-btn-ghost"}`} style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => setActiveCats((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]))}>
                {c} ({sources.filter((s) => s.category === c).length})
              </button>
            ))}
            <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => setActiveCats(categories)}>All</button>
            <button className={`rx-btn ${skipBestEffort ? "rx-btn-green" : "rx-btn-ghost"}`} style={{ padding: "6px 12px", fontSize: 12 }} onClick={() => setSkipBestEffort((v) => !v)}>Primary sources only</button>
          </div>
        </div>

        <div className="rx-btn-row" style={{ marginTop: 14 }}>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadJson(safeFilename("photo-" + data.handle, "match"), data)}><i className="fa-solid fa-download" /> Export JSON</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadCsv(safeFilename("photo-" + data.handle, "match"), exportCsvRows())}><i className="fa-solid fa-file-csv" /> Export CSV</button>
          <button className="rx-btn rx-btn-ghost" disabled={imageRows.length === 0} onClick={() => copyText(imageRows.map((r) => r.platform + "\t" + (r.imageUrl || "") + "\t" + (r.fingerprint?.sha256 || "")).join("\n"))}><i className="fa-solid fa-copy" /> Copy Image URLs + Hashes</button>
          <button className="rx-btn rx-btn-ghost" disabled={matchRows.length === 0} onClick={() => copyText(matchRows.map((r) => r.platform + " " + r.similarityPct + "% " + (r.imageUrl || "")).join("\n"))}><i className="fa-solid fa-triangle-exclamation" /> Copy Matches ({matchRows.length})</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={search}><i className="fa-solid fa-arrows-rotate" /> Re-run Search</button>
        </div>

        {err ? <div className="rx-alert rx-alert-error" style={{ marginTop: 12 }}>{err}</div> : null}
        {loading ? (
          <div style={{ marginTop: 12 }}>
            <div className="rx-progress"><div style={{ width: "70%" }} /></div>
            <div style={{ fontSize: 12, color: "var(--rx-muted)", marginTop: 6 }}>Resolving profile images and computing fingerprints ({selectedIds.length} sources, 5 concurrent)…</div>
          </div>
        ) : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} title="reconx — photo match" />
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Summary</h3>
            {data ? <span className="rx-badge rx-badge-green">{data.imagesFound} images</span> : <span className="rx-badge rx-badge-gray">idle</span>}
          </div>
          {!data ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Run a search to fingerprint public profile images for the handle.</div>
          ) : (
            <dl className="rx-kv">
              <dt>Handle</dt><dd className="rx-mono">@{data.handle}</dd>
              <dt>Sources checked</dt><dd>{data.total}</dd>
              <dt>Profile images</dt><dd><strong style={{ color: "#6ee7b7" }}>{data.imagesFound}</strong></dd>
              <dt>No account</dt><dd>{data.counts.no_account ?? 0}</dd>
              <dt>No image</dt><dd>{data.counts.no_image ?? 0}</dd>
              <dt>Blocked</dt><dd>{data.counts.blocked ?? 0}</dd>
              <dt>Errors</dt><dd>{data.counts.error ?? 0}</dd>
              <dt>Reference</dt><dd>{data.reference.supplied ? "supplied — " + data.matches + " match(es) ≥85%" : "not supplied (presence only)"}</dd>
              <dt>Duration</dt><dd>{(data.durationMs / 1000).toFixed(1)}s</dd>
            </dl>
          )}
        </div>
      </div>

      {data ? (
        <div className="rx-card">
          <div className="rx-card-title">
            <h3>Results ({shown.length} / {data.total})</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <select className="rx-select" style={{ maxWidth: 190 }} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                {["All", "image_found", "no_account", "no_image", "blocked", "error"].map((s) => <option key={s} value={s}>{s === "All" ? "All statuses" : STATUS_LABEL[s] ?? s}</option>)}
              </select>
              <input className="rx-input" style={{ maxWidth: 220 }} placeholder="Search platform or verdict…" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
          </div>
          <div className="rx-table-wrap" style={{ maxHeight: 620, overflowY: "auto" }}>
            <table className="rx-table">
              <thead><tr><th>Preview</th><th>Platform</th><th>Status</th><th>Similarity</th><th>Image</th><th>Fingerprint</th><th>Signal</th><th></th></tr></thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.sourceId}>
                    <td>
                      {r.imageUrl ? (
                        // eslint-disable-next-line @next/next/no-img-element
                        <img src={r.imageUrl} alt={r.platform + " profile image"} loading="lazy" referrerPolicy="no-referrer" style={{ width: 44, height: 44, objectFit: "cover", borderRadius: 10, border: "1px solid var(--rx-border)", background: "#05070f" }} onError={(e) => { (e.currentTarget as HTMLImageElement).style.visibility = "hidden"; }} />
                      ) : (
                        <div style={{ width: 44, height: 44, borderRadius: 10, border: "1px dashed rgba(148,163,184,0.3)", display: "grid", placeItems: "center", color: "#475569", fontSize: 12 }}><i className="fa-solid fa-image" /></div>
                      )}
                    </td>
                    <td><strong>{r.platform}</strong><div style={{ fontSize: 11, color: "var(--rx-muted)" }}>{r.category}</div></td>
                    <td><span className={`rx-badge ${STATUS_BADGE[r.status] ?? "rx-badge-gray"}`}>{STATUS_LABEL[r.status] ?? r.status}</span></td>
                    <td>
                      {r.similarityPct === null ? <span style={{ color: "var(--rx-muted)", fontSize: 12 }}>—</span> : (
                        <span className={`rx-badge ${r.similarityPct >= 85 ? "rx-badge-red" : r.similarityPct >= 60 ? "rx-badge-amber" : "rx-badge-gray"}`}>{r.similarityPct}%</span>
                      )}
                      {r.verdict ? <div style={{ fontSize: 11, color: "var(--rx-muted)", marginTop: 4, maxWidth: 240 }}>{r.verdict}</div> : null}
                    </td>
                    <td className="rx-mono" style={{ fontSize: 11, maxWidth: 220 }}>
                      {r.imageUrl ? <a href={r.imageUrl} target="_blank" rel="noopener noreferrer nofollow" style={{ color: "var(--rx-blue)", wordBreak: "break-all" }}>{r.imageUrl.replace(/^https?:\/\//, "").slice(0, 60)}</a> : "—"}
                    </td>
                    <td className="rx-mono" style={{ fontSize: 11 }}>
                      {r.fingerprint ? (
                        <>
                          <div>{r.fingerprint.format ?? "?"} · {r.fingerprint.width ?? "?"}×{r.fingerprint.height ?? "?"} · {Math.round(r.fingerprint.bytes / 1024)}KB</div>
                          <div style={{ color: "var(--rx-muted)" }}>sha256 {r.fingerprint.sha256.slice(0, 16)}…</div>
                          <div style={{ color: "var(--rx-muted)" }}>dHash {r.fingerprint.dHash ?? "n/a"}</div>
                        </>
                      ) : "—"}
                    </td>
                    <td style={{ fontSize: 11.5, color: "var(--rx-muted)", maxWidth: 300 }}>
                      {r.signal}
                      {r.note ? <div style={{ fontSize: 11, color: "#fcd34d", marginTop: 3 }}>{r.note}</div> : null}
                    </td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12, marginRight: 6 }} disabled={!r.fingerprint} onClick={() => copyText(JSON.stringify(r.fingerprint, null, 2))}>Hash</button>
                      <button className="rx-btn rx-btn-ghost" style={{ padding: "4px 10px", fontSize: 12 }} disabled={!r.imageUrl} onClick={() => copyText(r.imageUrl!)}>Copy URL</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="rx-alert rx-alert-info" style={{ marginTop: 12, fontSize: 12.5 }}>
            <i className="fa-solid fa-circle-info" /> <strong>How to read this:</strong> 100% means byte-identical files; ≥85% perceptual similarity means visually the same artwork (resized/recompressed); 60–84% is a possible variant worth manual review; below that is different imagery. <strong>no account</strong> = the platform says the handle does not exist; <strong>blocked</strong> = the platform refused automated access. Nothing here identifies a person — verify manually before acting.
          </div>
        </div>
      ) : null}
    </div>
  );
}
