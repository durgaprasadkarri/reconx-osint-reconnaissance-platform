"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  ArcElement,
  PointElement,
  LineElement,
  Filler,
  Tooltip,
  Legend,
} from "chart.js";
import { Bar, Doughnut, Line } from "react-chartjs-2";
import Terminal, { TermLine } from "@/components/Terminal";
import { apiGet, apiPost, downloadJson, getUsername, pushHistory, timeAgo } from "@/lib/client";

ChartJS.register(CategoryScale, LinearScale, BarElement, ArcElement, PointElement, LineElement, Filler, Tooltip, Legend);

interface Stats {
  totalScans: number;
  totalTargets: number;
  domainsDiscovered: number;
  subdomainsFound: number;
  ipsIdentified: number;
  emailsDiscovered: number;
  phonesDiscovered: number;
  issuesDetected: number;
  scansByType: Array<{ type: string; count: number }>;
  scansByDay: Array<{ day: string; count: number }>;
  recentScans: Array<{ id: number; target: string; username: string; scanType: string; status: string; createdAt: string; findings: number }>;
  topUsers: Array<{ username: string; count: number }>;
  savedTargets: number;
  destructiveActions: number;
}

export default function DashboardPage() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [lines, setLines] = useState<TermLine[]>([]);
  const [lastFull, setLastFull] = useState<unknown>(null);
  const abortRef = useRef<AbortController | null>(null);

  const push = useCallback((text: string, cls?: string) => {
    setLines((prev) => [...prev.slice(-300), { text, cls }]);
  }, []);

  const loadStats = useCallback(async () => {
    setLoading(true);
    setErr(null);
    const r = await apiGet<Stats>("/api/stats");
    if (r.ok && r.data) setStats(r.data);
    else setErr(r.error || "Failed to load statistics");
    setLoading(false);
  }, []);

  useEffect(() => {
    loadStats();
    push("$ reconx dashboard initialized", "t-dim");
    push(`$ operator: ${getUsername() || "anonymous (set your username in the sidebar)"}`, getUsername() ? "t-purple" : "t-amber");
    push("$ data sources: DoH • RDAP • CT logs • TLS • HTTP", "t-blue");
  }, [loadStats, push]);

  const startFullScan = async () => {
    const t = target.trim();
    if (!t) {
      push("$ [!] enter a domain first (e.g. example.com)", "t-red");
      return;
    }
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setScanning(true);
    setProgress(6);
    setLastFull(null);
    push(`$ reconx full-scan --target ${t} --user ${getUsername() || "anonymous"}`, "t-green");
    const stages = [
      "resolving DNS via DoH (cloudflare/google)…",
      "querying RDAP registries…",
      "harvesting Certificate Transparency logs…",
      "inspecting TLS certificate…",
      "fingerprinting web technologies…",
      "harvesting public emails…",
      "correlating exposure findings…",
    ];
    let si = 0;
    push(`[1/7] ${stages[0]}`, "t-blue");
    const tick = setInterval(() => {
      si += 1;
      if (si < stages.length) {
        push(`[${si + 1}/7] ${stages[si]}`, "t-blue");
        setProgress(6 + Math.round((si / stages.length) * 80));
      }
    }, 1400);

    try {
      const r = await apiPost("/api/scan/full", { target: t }, ctrl.signal);
      clearInterval(tick);
      if (!r.ok) {
        push(`$ [!] full scan failed: ${r.error}`, "t-red");
        setProgress(0);
        return;
      }
      setProgress(100);
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const d = r.data as any;
      setLastFull(d);
      push(`$ [+] dns: ${(d?.domain?.ips ?? []).length} IPs • subdomains: ${d?.subdomains?.count ?? 0} • emails: ${d?.emails?.count ?? 0} • phones: ${d?.phones?.count ?? 0}`, "t-green");
      push(`$ [+] risk score ${d?.exposure?.riskScore ?? 0}/100 (${d?.exposure?.riskLevel ?? "?"}) • findings: ${(d?.exposure?.findings ?? []).length}`, "t-purple");
      if (r.warnings?.length) push(`$ [!] partial: ${r.warnings.join(" | ").slice(0, 300)}`, "t-amber");
      push("$ [+] full scan complete — report ready in Reports + History", "t-green");
      pushHistory({
        id: `${Date.now()}-full`,
        target: t,
        scanType: "full",
        label: "Full Recon Scan",
        status: "completed",
        findings: (d?.exposure?.findings ?? []).length,
        createdAt: new Date().toISOString(),
        scanId: r.scanId ?? null,
        result: d,
      });
      loadStats();
    } catch (e) {
      clearInterval(tick);
      if ((e as Error).name === "AbortError") push("$ [!] scan cancelled by operator", "t-amber");
      else push(`$ [!] ${((e as Error).message || "scan error")}`, "t-red");
      setProgress(0);
    } finally {
      setScanning(false);
    }
  };

  const stopScan = () => {
    abortRef.current?.abort();
    push("$ stop requested — aborting active scan…", "t-amber");
  };

  const chartData = useMemo(() => {
    const byType = stats?.scansByType ?? [];
    const byDay = stats?.scansByDay ?? [];
    return {
      doughnut: {
        labels: byType.length ? byType.map((x) => x.type) : ["no data"],
        datasets: [
          {
            data: byType.length ? byType.map((x) => x.count) : [1],
            backgroundColor: ["#38bdf8", "#a78bfa", "#34d399", "#fbbf24", "#fb7185", "#818cf8", "#22d3ee", "#e879f9"],
            borderColor: "#0d1430",
            borderWidth: 3,
          },
        ],
      },
      bar: {
        labels: ["Domains", "Subdomains", "IPs", "Emails", "Phones", "Issues"],
        datasets: [
          {
            label: "Discovered",
            data: [stats?.domainsDiscovered ?? 0, stats?.subdomainsFound ?? 0, stats?.ipsIdentified ?? 0, stats?.emailsDiscovered ?? 0, stats?.phonesDiscovered ?? 0, stats?.issuesDetected ?? 0],
            backgroundColor: ["#38bdf8", "#a78bfa", "#34d399", "#fbbf24", "#22d3ee", "#fb7185"],
            borderRadius: 8,
          },
        ],
      },
      line: {
        labels: byDay.length ? byDay.map((x) => x.day.slice(5)) : ["—"],
        datasets: [
          {
            label: "Scans / day (14d)",
            data: byDay.length ? byDay.map((x) => x.count) : [0],
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56,189,248,0.15)",
            fill: true,
            tension: 0.4,
            pointBackgroundColor: "#a78bfa",
          },
        ],
      },
    };
  }, [stats]);

  const chartOpts = { plugins: { legend: { labels: { color: "#b9c6e2", font: { size: 11 } } } }, scales: { x: { ticks: { color: "#8ea0c2" }, grid: { color: "rgba(99,140,255,0.08)" } }, y: { ticks: { color: "#8ea0c2" }, grid: { color: "rgba(99,140,255,0.08)" } } } } as const;

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <p style={{ margin: 0, fontSize: 12, letterSpacing: "0.14em", textTransform: "uppercase", color: "var(--rx-blue)", fontWeight: 800 }}>
            <span className="rx-pulse" style={{ marginRight: 8 }} /> Live • Defensive OSINT
          </p>
          <h1 className="rx-page-title" style={{ marginTop: 8 }}>Security Reconnaissance Dashboard</h1>
          <p className="rx-page-sub">Collect and analyze publicly available information — DNS, RDAP, Certificate Transparency, TLS, HTTP headers — from real live data sources. All counters below reflect actual scan results stored in the database.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-ghost" onClick={loadStats} disabled={loading}>
            <i className="fa-solid fa-rotate-right" /> Refresh
          </button>
          <Link href="/watchlist" className="rx-btn rx-btn-ghost" style={{ textDecoration: "none" }}>
            <i className="fa-solid fa-star" /> Watchlist
          </Link>
          <Link href="/reports" className="rx-btn rx-btn-purple" style={{ textDecoration: "none" }}>
            <i className="fa-solid fa-file-lines" /> Reports
          </Link>
          <Link href="/history" className="rx-btn rx-btn-danger" style={{ textDecoration: "none" }}>
            <i className="fa-solid fa-trash-can" /> Manage / Delete Data
          </Link>
        </div>
      </div>

      {err ? <div className="rx-alert rx-alert-error" style={{ marginBottom: 16 }}><i className="fa-solid fa-triangle-exclamation" /> {err}</div> : null}

      <div className="rx-grid-stats" style={{ marginBottom: 16 }}>
        {[
          { label: "Total Targets Scanned", value: stats?.totalTargets ?? 0, sub: `${stats?.totalScans ?? 0} scans executed`, icon: "fa-crosshairs" },
          { label: "Domains Discovered", value: stats?.domainsDiscovered ?? 0, sub: "RDAP + DNS verified", icon: "fa-globe" },
          { label: "Subdomains Found", value: stats?.subdomainsFound ?? 0, sub: "Certificate Transparency", icon: "fa-diagram-project" },
          { label: "IP Addresses Identified", value: stats?.ipsIdentified ?? 0, sub: "A / AAAA / intel", icon: "fa-network-wired" },
          { label: "Emails Discovered", value: stats?.emailsDiscovered ?? 0, sub: "Public pages only", icon: "fa-envelope-open-text" },
          { label: "Phone Numbers Discovered", value: stats?.phonesDiscovered ?? 0, sub: "Public pages, ITU metadata", icon: "fa-phone" },
          { label: "Security Issues Detected", value: stats?.issuesDetected ?? 0, sub: "Exposure findings", icon: "fa-shield-halved" },
          { label: "Watchlist Targets", value: stats?.savedTargets ?? 0, sub: "Saved for repeat scans", icon: "fa-star" },
          { label: "Data Actions Logged", value: stats?.destructiveActions ?? 0, sub: "Audit trail entries", icon: "fa-file-shield" },
        ].map((s) => (
          <div key={s.label} className="rx-stat">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="rx-stat-label">{s.label}</span>
              <i className={`fa-solid ${s.icon}`} style={{ color: "rgba(56,189,248,0.6)" }} />
            </div>
            <div className="rx-stat-value">{loading ? "…" : s.value.toLocaleString()}</div>
            <div className="rx-stat-sub">{s.sub}</div>
          </div>
        ))}
      </div>

      <div className="rx-card" style={{ marginBottom: 16 }}>
        <div className="rx-card-title">
          <h3><i className="fa-solid fa-rocket" style={{ color: "var(--rx-blue)", marginRight: 8 }} /> Full Reconnaissance Scan</h3>
          <span className={`rx-badge ${scanning ? "rx-badge-amber" : "rx-badge-green"}`}>
            {scanning ? "● SCANNING" : "● READY"}
          </span>
        </div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            className="rx-input"
            style={{ flex: "1 1 280px" }}
            placeholder="Enter target domain — e.g. example.com"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") startFullScan(); }}
            disabled={scanning}
          />
          {!scanning ? (
            <button className="rx-btn rx-btn-primary" onClick={startFullScan}>
              <i className="fa-solid fa-play" /> Start Full Scan
            </button>
          ) : (
            <button className="rx-btn rx-btn-danger" onClick={stopScan}>
              <i className="fa-solid fa-stop" /> Stop Scan
            </button>
          )}
          <button
            className="rx-btn rx-btn-ghost"
            disabled={!lastFull}
            onClick={() => lastFull && downloadJson(`reconx-full-${target || "scan"}`, lastFull)}
          >
            <i className="fa-solid fa-download" /> Export JSON
          </button>
        </div>
        {scanning || progress > 0 ? (
          <div style={{ marginTop: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "var(--rx-muted)", marginBottom: 6 }}>
              <span>{scanning ? "Scan in progress — streaming live output…" : "Scan complete"}</span>
              <span>{progress}%</span>
            </div>
            <div className="rx-progress"><div style={{ width: `${progress}%` }} /></div>
          </div>
        ) : null}
      </div>

      <div className="rx-two-col" style={{ marginBottom: 16 }}>
        <Terminal lines={lines} />
        <div className="rx-card">
          <div className="rx-card-title">
            <h3><i className="fa-solid fa-clock-rotate-left" style={{ color: "var(--rx-purple)", marginRight: 8 }} /> Recent Scans</h3>
            <Link href="/history" style={{ fontSize: 12, color: "var(--rx-blue)" }}>View all →</Link>
          </div>
          {(stats?.recentScans ?? []).length === 0 ? (
            <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>No scans yet. Run your first reconnaissance above — every module writes real results here.</div>
          ) : (
            <div className="rx-table-wrap">
              <table className="rx-table">
                <thead><tr><th>Target</th><th>Operator</th><th>Type</th><th>Status</th><th>When</th></tr></thead>
                <tbody>
                  {stats!.recentScans.map((s) => (
                    <tr key={s.id}>
                      <td className="rx-mono">{s.target}</td>
                      <td><span className="rx-badge rx-badge-purple"><i className="fa-solid fa-user" style={{ fontSize: 10 }} /> {s.username}</span></td>
                      <td><span className="rx-badge rx-badge-blue">{s.scanType}</span></td>
                      <td><span className={`rx-badge ${s.status === "completed" ? "rx-badge-green" : s.status === "failed" ? "rx-badge-red" : "rx-badge-amber"}`}>{s.status}</span></td>
                      <td style={{ color: "var(--rx-muted)", whiteSpace: "nowrap" }}>{timeAgo(s.createdAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {(stats?.topUsers ?? []).length > 0 ? (
            <div style={{ marginTop: 12, display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
              <span style={{ fontSize: 11, color: "var(--rx-muted)", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 700 }}>Operators:</span>
              {stats!.topUsers.map((u) => <span key={u.username} className="rx-badge rx-badge-gray"><i className="fa-solid fa-user" style={{ fontSize: 10 }} /> {u.username} · {u.count}</span>)}
            </div>
          ) : null}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(280px,1fr))", gap: 16 }}>
        <div className="rx-card">
          <div className="rx-card-title"><h3>Asset Discovery</h3></div>
          <Bar data={chartData.bar} options={chartOpts} height={220} />
        </div>
        <div className="rx-card">
          <div className="rx-card-title"><h3>Scans by Module</h3></div>
          <div style={{ maxWidth: 280, margin: "0 auto" }}>
            <Doughnut data={chartData.doughnut} options={{ plugins: { legend: { position: "bottom", labels: { color: "#b9c6e2", font: { size: 11 } } } } }} />
          </div>
        </div>
        <div className="rx-card">
          <div className="rx-card-title"><h3>Scan Activity</h3></div>
          <Line data={chartData.line} options={chartOpts} height={220} />
        </div>
      </div>
    </div>
  );
}
