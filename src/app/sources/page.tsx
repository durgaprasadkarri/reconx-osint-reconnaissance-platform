"use client";

import { useCallback, useEffect, useState } from "react";
import { apiGet, downloadJson } from "@/lib/client";

interface Probe {
  id: string;
  name: string;
  purpose: string;
  endpoint: string;
  ok: boolean;
  latencyMs: number;
  detail: string;
  error: string | null;
}

interface HealthData {
  probes: Probe[];
  online: number;
  offline: number;
  total: number;
  checkedAt: string;
  averageLatencyMs: number;
}

export default function SourcesPage() {
  const [data, setData] = useState<HealthData | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [auto, setAuto] = useState(false);

  const check = useCallback(async () => {
    setLoading(true);
    setErr(null);
    const r = await apiGet<HealthData>("/api/sources/health");
    if (r.ok && r.data) setData(r.data);
    else setErr(r.error || "Health check failed");
    setLoading(false);
  }, []);

  useEffect(() => {
    check();
  }, [check]);

  useEffect(() => {
    if (!auto) return;
    const t = setInterval(check, 60000);
    return () => clearInterval(t);
  }, [auto, check]);

  function latencyBadge(ms: number) {
    if (ms < 600) return <span className="rx-badge rx-badge-green">{ms}ms</span>;
    if (ms < 2000) return <span className="rx-badge rx-badge-amber">{ms}ms</span>;
    return <span className="rx-badge rx-badge-red">{ms}ms</span>;
  }

  return (
    <div>
      <div className="rx-section-head">
        <div>
          <h1 className="rx-page-title">Data Source Health</h1>
          <p className="rx-page-sub">Every ReconX module depends on public upstream services. This monitor probes each one live and reports real latency or an honest unavailability reason — so a failed scan never looks like a false negative.</p>
        </div>
        <div className="rx-btn-row rx-no-print">
          <button className="rx-btn rx-btn-primary" onClick={check} disabled={loading}>{loading ? <span className="rx-spinner" /> : <i className="fa-solid fa-stethoscope" />} Re-check All</button>
          <button className={`rx-btn ${auto ? "rx-btn-green" : "rx-btn-ghost"}`} onClick={() => setAuto((v) => !v)}><i className="fa-solid fa-clock" /> Auto (60s): {auto ? "ON" : "OFF"}</button>
          <button className="rx-btn rx-btn-ghost" disabled={!data} onClick={() => data && downloadJson("reconx-source-health", data)}><i className="fa-solid fa-download" /> Export JSON</button>
        </div>
      </div>

      {err ? <div className="rx-alert rx-alert-error" style={{ marginBottom: 16 }}>{err}</div> : null}

      <div className="rx-grid-stats" style={{ marginBottom: 16 }}>
        {[
          { label: "Sources Online", value: data ? data.online + " / " + data.total : "…", icon: "fa-circle-check" },
          { label: "Sources Down", value: data ? String(data.offline) : "…", icon: "fa-triangle-exclamation" },
          { label: "Average Latency", value: data ? data.averageLatencyMs + "ms" : "…", icon: "fa-gauge-high" },
          { label: "Last Check", value: data ? new Date(data.checkedAt).toLocaleTimeString() : "…", icon: "fa-clock" },
        ].map((s) => (
          <div key={s.label} className="rx-stat">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="rx-stat-label">{s.label}</span>
              <i className={`fa-solid ${s.icon}`} style={{ color: "rgba(56,189,248,0.6)" }} />
            </div>
            <div className="rx-stat-value" style={{ fontSize: 24 }}>{s.value}</div>
          </div>
        ))}
      </div>

      <div className="rx-card">
        <div className="rx-card-title"><h3>Upstream Services</h3>{loading ? <span className="rx-spinner" /> : null}</div>
        {!data ? (
          <div style={{ color: "var(--rx-muted)", fontSize: 13 }}>Probing sources…</div>
        ) : (
          <div className="rx-table-wrap">
            <table className="rx-table">
              <thead><tr><th>Source</th><th>Used For</th><th>Endpoint</th><th>Status</th><th>Latency</th><th>Result / Reason</th></tr></thead>
              <tbody>
                {data.probes.map((p) => (
                  <tr key={p.id}>
                    <td><strong>{p.name}</strong></td>
                    <td style={{ color: "var(--rx-muted)", fontSize: 12 }}>{p.purpose}</td>
                    <td className="rx-mono" style={{ fontSize: 12 }}>{p.endpoint}</td>
                    <td>{p.ok ? <span className="rx-badge rx-badge-green"><span className="rx-pulse" style={{ width: 7, height: 7 }} /> online</span> : <span className="rx-badge rx-badge-red">unavailable</span>}</td>
                    <td>{latencyBadge(p.latencyMs)}</td>
                    <td style={{ fontSize: 12 }}>{p.ok ? p.detail : <span style={{ color: "#fda4af" }}>{p.error}</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="rx-alert rx-alert-info" style={{ marginTop: 14 }}>
          <i className="fa-solid fa-circle-info" /> If a source shows <strong>unavailable</strong>, the dependent module will surface that error honestly instead of returning fabricated data. Public services such as crt.sh are frequently throttled — retry after a minute.
        </div>
      </div>
    </div>
  );
}
