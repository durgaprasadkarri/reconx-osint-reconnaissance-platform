import { fetchWithTimeout } from "./fetch-timeout";

interface CrtEntry {
  common_name?: string;
  name_value?: string;
  issuer_name?: string;
  not_before?: string;
  not_after?: string;
}

export interface CtResult {
  domain: string;
  subdomains: string[];
  count: number;
  issuers: string[];
  source: string;
  queriedAt: string;
}

export async function fetchCtSubdomains(domain: string): Promise<CtResult> {
  const d = domain.trim().toLowerCase();
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(d)}&output=json`;
  let res: Response | null = null;
  let lastErr = "";
  for (let attempt = 1; attempt <= 2 && !res; attempt++) {
    try {
      res = await fetchWithTimeout(
        url,
        { headers: { Accept: "application/json", "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)" } },
        attempt === 1 ? 20000 : 30000
      );
    } catch (e) {
      const msg = (e as Error).name === "AbortError" ? "timed out" : (e as Error).message;
      lastErr = msg;
      res = null;
    }
  }
  if (!res) {
    throw new Error(`Certificate Transparency source (crt.sh) unavailable: ${lastErr}. The public CT service is often slow or throttled — retry in a minute.`);
  }
  if (!res.ok) {
    if (res.status === 404) {
      return { domain: d, subdomains: [], count: 0, issuers: [], source: url, queriedAt: new Date().toISOString() };
    }
    throw new Error(`Certificate Transparency HTTP ${res.status}`);
  }
  const text = await res.text();
  if (!text || text.trim() === "" || text.trim() === "null") {
    return { domain: d, subdomains: [], count: 0, issuers: [], source: url, queriedAt: new Date().toISOString() };
  }
  let json: CrtEntry[];
  try {
    json = JSON.parse(text) as CrtEntry[];
  } catch {
    throw new Error("Certificate Transparency returned non-JSON (service may be throttling; retry shortly)");
  }
  if (!Array.isArray(json)) {
    return { domain: d, subdomains: [], count: 0, issuers: [], source: url, queriedAt: new Date().toISOString() };
  }
  const set = new Set<string>();
  const issuers = new Set<string>();
  for (const entry of json.slice(0, 10000)) {
    if (entry.issuer_name) {
      const m = entry.issuer_name.match(/O=([^,]+)/);
      issuers.add((m?.[1] ?? entry.issuer_name).trim().slice(0, 80));
    }
    const raw = entry.name_value ?? entry.common_name ?? "";
    for (const line of raw.split("\n")) {
      let s = line.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
      if (!s) continue;
      if (s.includes(" ") || s.includes("@") || s.includes("/") || s.includes("*")) continue;
      if (!s.endsWith(d)) continue;
      if (s.length > 253) continue;
      set.add(s);
    }
  }
  const subdomains = [...set].sort();
  return {
    domain: d,
    subdomains,
    count: subdomains.length,
    issuers: [...issuers].slice(0, 10),
    source: url,
    queriedAt: new Date().toISOString(),
  };
}
