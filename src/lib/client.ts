"use client";

const USER_KEY = "reconx_username";

export function getUsername(): string {
  try {
    return localStorage.getItem(USER_KEY)?.trim() || "";
  } catch {
    return "";
  }
}

export function setUsername(name: string): string {
  const clean = name.trim().replace(/[^a-zA-Z0-9._@ -]/g, "").slice(0, 40);
  try {
    if (clean) localStorage.setItem(USER_KEY, clean);
    else localStorage.removeItem(USER_KEY);
  } catch {
    /* ignore */
  }
  window.dispatchEvent(new Event("reconx-user-change"));
  return clean;
}

export interface HistoryEntry {
  id: string;
  target: string;
  username?: string;
  scanType: string;
  label: string;
  status: string;
  findings: number;
  createdAt: string;
  scanId: number | null;
  result: unknown;
}

const HISTORY_KEY = "reconx_history_v1";

export function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const arr = JSON.parse(raw) as HistoryEntry[];
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

export function pushHistory(entry: HistoryEntry): HistoryEntry[] {
  try {
    const existing = loadHistory();
    const withUser = { ...entry, username: entry.username || getUsername() || "anonymous" };
    const next = [withUser, ...existing].slice(0, 200);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    return next;
  } catch {
    return [entry];
  }
}

export function clearHistory(): void {
  localStorage.removeItem(HISTORY_KEY);
}

export function deleteHistoryEntry(id: string): HistoryEntry[] {
  const next = loadHistory().filter((h) => h.id !== id);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
  } catch {
    /* ignore */
  }
  return next;
}

/** Stamps every export with the active operator username + timestamp (attribution). */
export function withOperator(data: unknown): unknown {
  const operator = getUsername() || "anonymous";
  const exportedAt = new Date().toISOString();
  if (Array.isArray(data)) return { operator, exportedAt, count: data.length, records: data };
  if (data && typeof data === "object") {
    const o = data as Record<string, unknown>;
    return { operator, exportedAt, ...o };
  }
  return { operator, exportedAt, value: data };
}

export function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(withOperator(data), null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename.endsWith(".json") ? filename : `${filename}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function toCsv(rows: Array<Record<string, unknown>>): string {
  if (rows.length === 0) return "";
  const headers = [...new Set(rows.flatMap((r) => Object.keys(r)))];
  const esc = (v: unknown): string => {
    if (v === null || v === undefined) return "";
    const s = Array.isArray(v) ? v.join("; ") : typeof v === "object" ? JSON.stringify(v) : String(v);
    if (/[",\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
    return s;
  };
  const lines = [headers.map(esc).join(",")];
  for (const r of rows) {
    lines.push(headers.map((h) => esc(r[h])).join(","));
  }
  return lines.join("\n");
}

export function downloadCsv(filename: string, rows: Array<Record<string, unknown>>): void {
  const operator = getUsername() || "anonymous";
  const csv = toCsv(rows.map((r) => ({ operator, ...r })));
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename.endsWith(".csv") ? filename : `${filename}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      return true;
    } catch {
      return false;
    }
  }
}

export async function apiPost<T = unknown>(path: string, body: unknown, signal?: AbortSignal): Promise<{ ok: boolean; data?: T; error?: string; scanId?: number | null; warnings?: string[]; durationMs?: number }> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-ReconX-User": getUsername() || "anonymous" },
    body: JSON.stringify(body),
    signal,
  });
  const json = (await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }))) as { ok: boolean; data?: T; error?: string; scanId?: number | null; warnings?: string[]; durationMs?: number };
  if (!res.ok && json.ok !== true) {
    return { ok: false, error: json.error || `Request failed (HTTP ${res.status})`, data: json.data };
  }
  return json;
}

export async function apiGet<T = unknown>(path: string, signal?: AbortSignal): Promise<{ ok: boolean; data?: T; error?: string }> {
  const res = await fetch(path, { signal, headers: { "X-ReconX-User": getUsername() || "anonymous" } });
  const json = (await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }))) as { ok: boolean; data?: T; error?: string };
  return json;
}

export function safeFilename(target: string, suffix: string): string {
  const clean = target.toLowerCase().replace(/[^a-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "scan";
  const user = (getUsername() || "anonymous").toLowerCase().replace(/[^a-z0-9._-]+/g, "").slice(0, 24) || "anonymous";
  const date = new Date().toISOString().slice(0, 10);
  return `reconx-${user}-${clean}-${suffix}-${date}`;
}

export function timeAgo(iso: string): string {
  try {
    const t = new Date(iso).getTime();
    const diff = Date.now() - t;
    if (diff < 60_000) return "just now";
    if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
    if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
    return `${Math.floor(diff / 86_400_000)}d ago`;
  } catch {
    return iso;
  }
}
