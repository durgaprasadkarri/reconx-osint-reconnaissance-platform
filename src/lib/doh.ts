import { fetchWithTimeout } from "./fetch-timeout";

export type DnsRecordType = "A" | "AAAA" | "MX" | "NS" | "TXT" | "CNAME" | "SOA" | "PTR" | "CAA" | "SRV" | "DMARC";

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status: number;
  Answer?: DohAnswer[];
  Question?: { name: string; type: number }[];
}

const TYPE_NUM: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  CAA: 257,
};

function cleanTxt(v: string): string {
  return v.replace(/^"|"$/g, "").trim();
}

async function queryOneProvider(name: string, type: string, provider: "cloudflare" | "google"): Promise<string[]> {
  const qtype = type === "DMARC" ? "TXT" : type;
  const qname = type === "DMARC" ? `_dmarc.${name}` : name;
  let url: string;
  let headers: Record<string, string> = {};
  if (provider === "cloudflare") {
    url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(qname)}&type=${encodeURIComponent(qtype)}`;
    headers = { accept: "application/dns-json" };
  } else {
    url = `https://dns.google/resolve?name=${encodeURIComponent(qname)}&type=${encodeURIComponent(qtype)}`;
  }
  const res = await fetchWithTimeout(
    url,
    {
      headers: {
        ...headers,
        "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)",
      },
    },
    12000
  );
  if (!res.ok) throw new Error(`${provider} DoH HTTP ${res.status}`);
  const json = (await res.json()) as DohResponse;
  if (json.Status !== 0) {
    if (json.Status === 3) return []; // NXDOMAIN -> empty
    if (!json.Answer) return [];
  }
  const answers = json.Answer ?? [];
  const want = TYPE_NUM[qtype];
  const filtered = want ? answers.filter((a) => a.type === want || qtype === "DMARC") : answers;
  const source = filtered.length > 0 ? filtered : answers;
  return source.map((a) => (qtype === "TXT" || type === "DMARC" ? cleanTxt(a.data) : a.data.trim().replace(/\.$/, "")));
}

export async function queryDoH(name: string, type: string): Promise<{ records: string[]; source: string }> {
  const errors: string[] = [];
  for (const provider of ["cloudflare", "google"] as const) {
    try {
      const records = await queryOneProvider(name, type, provider);
      return { records, source: provider === "cloudflare" ? "Cloudflare DoH" : "Google DoH" };
    } catch (e) {
      errors.push(`${provider}: ${(e as Error).message}`);
    }
  }
  throw new Error(`All DoH providers failed for ${name} ${type} (${errors.join("; ")})`);
}

export interface AllDnsResult {
  domain: string;
  records: Record<string, string[]>;
  sources: Record<string, string>;
  errors: Record<string, string>;
  queriedAt: string;
}

export async function queryAllDns(domain: string): Promise<AllDnsResult> {
  const types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"] as const;
  const records: Record<string, string[]> = {};
  const sources: Record<string, string> = {};
  const errors: Record<string, string> = {};
  await Promise.all(
    types.map(async (t) => {
      try {
        const r = await queryDoH(domain, t);
        records[t] = r.records;
        sources[t] = r.source;
      } catch (e) {
        records[t] = [];
        errors[t] = (e as Error).message;
      }
    })
  );
  // DMARC + SPF extras
  try {
    const dmarc = await queryDoH(domain, "DMARC");
    records["DMARC"] = dmarc.records;
    sources["DMARC"] = dmarc.source;
  } catch (e) {
    records["DMARC"] = [];
    errors["DMARC"] = (e as Error).message;
  }
  return { domain, records, sources, errors, queriedAt: new Date().toISOString() };
}

export function ipToArpa(ip: string): string | null {
  if (ip.includes(":")) {
    // IPv6 -> ip6.arpa
    try {
      const expanded = expandIPv6(ip);
      if (!expanded) return null;
      const hex = expanded.replace(/:/g, "");
      return [...hex].reverse().join(".") + ".ip6.arpa";
    } catch {
      return null;
    }
  }
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  return [...parts].reverse().join(".") + ".in-addr.arpa";
}

function expandIPv6(ip: string): string | null {
  // Use manual expansion
  try {
    const [head, tail] = ip.split("::");
    const headParts = head ? head.split(":").filter(Boolean) : [];
    const tailParts = tail ? tail.split(":").filter(Boolean) : [];
    const missing = 8 - headParts.length - tailParts.length;
    const zeros = Array(Math.max(0, missing)).fill("0000");
    const full = [...headParts, ...zeros, ...tailParts];
    if (full.length !== 8) return null;
    return full.map((p) => p.padStart(4, "0")).join(":");
  } catch {
    return null;
  }
}

export async function reverseDns(ip: string): Promise<{ ptr: string[]; source: string }> {
  const arpa = ipToArpa(ip);
  if (!arpa) throw new Error("Invalid IP for reverse DNS");
  const r = await queryDoH(arpa, "PTR");
  return { ptr: r.records, source: r.source };
}
