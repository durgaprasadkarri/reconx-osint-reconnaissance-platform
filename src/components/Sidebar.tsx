"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import UserBadge from "./UserBadge";

const NAV = [
  { section: "Overview" },
  { href: "/", label: "Dashboard", icon: "◈" },
  { href: "/watchlist", label: "Watchlist & Bulk", icon: "★" },
  { section: "Recon Modules" },
  { href: "/domain", label: "Domain Recon", icon: "⬡" },
  { href: "/subdomains", label: "Subdomains", icon: "⬢" },
  { href: "/email", label: "Email Intel", icon: "✉" },
  { href: "/phone", label: "Phone Intel", icon: "☎" },
  { href: "/ip", label: "IP Intelligence", icon: "◎" },
  { href: "/ports", label: "Port Scanner", icon: "⚙" },
  { href: "/ssl", label: "SSL Analyzer", icon: "🔒" },
  { href: "/technology", label: "Technology", icon: "▦" },
  { href: "/exposure", label: "Exposure Analyzer", icon: "⚠" },
  { section: "Analysis" },
  { href: "/handles", label: "Handle Search", icon: "＠" },
  { href: "/photo-match", label: "Photo Match", icon: "🖼" },
  { href: "/compare", label: "Scan Compare", icon: "⇄" },
  { href: "/sources", label: "Data Sources", icon: "🛰" },
  { section: "Data" },
  { href: "/history", label: "Scan History", icon: "◔" },
  { href: "/reports", label: "Reports", icon: "▤" },
];

export default function Sidebar() {
  const pathname = usePathname();
  return (
    <aside className="rx-sidebar">
      <div className="rx-brand">
        <div className="rx-logo">RX</div>
        <div>
          <div style={{ fontWeight: 900, fontSize: 19, letterSpacing: "-0.01em" }}>
            Recon<span style={{ background: "linear-gradient(90deg,#38bdf8,#a78bfa)", WebkitBackgroundClip: "text", backgroundClip: "text", color: "transparent" }}>X</span>
          </div>
          <div style={{ fontSize: 11, color: "var(--rx-muted)", letterSpacing: "0.12em", textTransform: "uppercase", fontWeight: 700 }}>
            OSINT Platform
          </div>
        </div>
      </div>
      <nav className="rx-nav">
        {NAV.map((item, i) =>
          "section" in item && !("href" in item) ? (
            <div key={i} className="rx-nav-label">
              {(item as { section: string }).section}
            </div>
          ) : (
            <Link
              key={(item as { href: string }).href}
              href={(item as { href: string }).href}
              className={`rx-nav-link ${pathname === (item as { href: string }).href ? "active" : ""}`}
            >
              <span className="rx-nav-icon">{(item as { icon: string }).icon}</span>
              {(item as { label: string }).label}
            </Link>
          )
        )}
      </nav>
      <UserBadge />
      <div className="rx-side-foot">
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
          <span className="rx-pulse" /> <strong style={{ color: "#6ee7b7" }}>Systems operational</strong>
        </div>
        Authorized & defensive OSINT only. No brute-force, no exploitation.
      </div>
    </aside>
  );
}
