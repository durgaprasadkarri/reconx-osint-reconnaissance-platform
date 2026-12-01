"use client";

import { useEffect, useState } from "react";
import { getUsername, setUsername } from "@/lib/client";

export default function UserBadge() {
  const [name, setName] = useState("");
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");

  useEffect(() => {
    setName(getUsername());
    const sync = () => setName(getUsername());
    window.addEventListener("reconx-user-change", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("reconx-user-change", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  function save() {
    const clean = setUsername(draft);
    setName(clean);
    setEditing(false);
  }

  const initials = (name || "?").split(/[\s._@-]+/).filter(Boolean).slice(0, 2).map((p) => p[0]?.toUpperCase()).join("") || "?";

  return (
    <div style={{ padding: "12px 14px", borderTop: "1px solid var(--rx-border)" }}>
      {!editing ? (
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ width: 34, height: 34, borderRadius: 10, display: "grid", placeItems: "center", fontWeight: 800, fontSize: 13, color: "#fff", background: "linear-gradient(135deg,#6366f1,#a78bfa)", flexShrink: 0 }}>{initials}</div>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div style={{ fontSize: 11, color: "var(--rx-muted)", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 700 }}>Operator</div>
            <div style={{ fontSize: 13.5, fontWeight: 700, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{name || <span style={{ color: "var(--rx-amber)" }}>not set</span>}</div>
          </div>
          <button className="rx-btn rx-btn-ghost" style={{ padding: "5px 9px", fontSize: 11 }} title="Set username" onClick={() => { setDraft(name); setEditing(true); }}>
            <i className="fa-solid fa-pen" />
          </button>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <input
            className="rx-input"
            style={{ padding: "8px 10px", fontSize: 13 }}
            placeholder="Your username / analyst ID"
            value={draft}
            maxLength={40}
            autoFocus
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") save(); if (e.key === "Escape") setEditing(false); }}
          />
          <div style={{ display: "flex", gap: 6 }}>
            <button className="rx-btn rx-btn-primary" style={{ padding: "6px 10px", fontSize: 12, flex: 1 }} onClick={save}><i className="fa-solid fa-check" /> Save</button>
            <button className="rx-btn rx-btn-ghost" style={{ padding: "6px 10px", fontSize: 12 }} onClick={() => setEditing(false)}>Cancel</button>
          </div>
        </div>
      )}
    </div>
  );
}
