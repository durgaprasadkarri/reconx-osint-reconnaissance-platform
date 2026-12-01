"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { getUsername, setUsername } from "@/lib/client";

interface Stats {
  totalScans: number;
  savedTargets: number;
  topUsers: Array<{ username: string; count: number }>;
}

/**
 * Global operator identity bar — rendered on every page so the active username is always
 * visible and editable, and so scan attribution is never ambiguous.
 */
export default function OperatorBar() {
  const [name, setName] = useState("");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [stats, setStats] = useState<Stats | null>(null);
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    const sync = () => setName(getUsername());
    sync();
    window.addEventListener("reconx-user-change", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("reconx-user-change", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  useEffect(() => {
    let alive = true;
    fetch("/api/stats", { headers: { "X-ReconX-User": getUsername() || "anonymous" } })
      .then((r) => r.json())
      .then((j) => {
        if (alive && j && j.ok) setStats(j.data as Stats);
      })
      .catch(() => {
        /* stats are non-critical */
      });
    return () => {
      alive = false;
    };
  }, [name]);

  function save() {
    const clean = setUsername(draft);
    setName(clean);
    setEditing(false);
  }

  const mine = stats?.topUsers.find((u) => u.username === (name || "anonymous"))?.count ?? 0;
  const showPrompt = !name && !dismissed;

  return (
    <div className="rx-operator-bar rx-no-print">
      <div className="rx-op-left">
        <span className="rx-op-avatar" aria-hidden="true">
          <i className="fa-solid fa-user-shield" />
        </span>
        {editing || showPrompt ? (
          <div className="rx-op-edit">
            <input
              className="rx-input rx-op-input"
              placeholder={showPrompt ? "Identify yourself — operator username" : "Operator username"}
              value={draft}
              maxLength={40}
              autoFocus
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") save();
                if (e.key === "Escape") {
                  setEditing(false);
                  setDismissed(true);
                }
              }}
            />
            <button className="rx-btn rx-btn-primary rx-op-btn" onClick={save}>
              <i className="fa-solid fa-check" /> Save
            </button>
            {editing ? (
              <button className="rx-btn rx-btn-ghost rx-op-btn" onClick={() => setEditing(false)}>
                Cancel
              </button>
            ) : (
              <button className="rx-btn rx-btn-ghost rx-op-btn" onClick={() => setDismissed(true)}>
                Later
              </button>
            )}
          </div>
        ) : (
          <div className="rx-op-identity">
            <span className="rx-op-label">Operator</span>
            <strong className="rx-op-name" title="Every scan, export and history entry is attributed to this username">
              {name}
            </strong>
            <button className="rx-op-pen" title="Change username" onClick={() => { setDraft(name); setEditing(true); }}>
              <i className="fa-solid fa-pen" />
            </button>
          </div>
        )}
      </div>

      <div className="rx-op-right">
        <span className="rx-badge rx-badge-blue" title="Server-side scans stored under your username">
          <i className="fa-solid fa-database" style={{ fontSize: 10 }} /> {mine} scan{mine === 1 ? "" : "s"} as {name || "anonymous"}
        </span>
        <span className="rx-badge rx-badge-gray" title="Total scans stored on this platform">
          <i className="fa-solid fa-layer-group" style={{ fontSize: 10 }} /> {stats?.totalScans ?? 0} platform-wide
        </span>
        <span className="rx-badge rx-badge-purple" title="Saved watchlist targets">
          <i className="fa-solid fa-star" style={{ fontSize: 10 }} /> {stats?.savedTargets ?? 0} watched
        </span>
        <Link href="/history" className="rx-op-link">History &amp; delete data</Link>
      </div>
    </div>
  );
}
