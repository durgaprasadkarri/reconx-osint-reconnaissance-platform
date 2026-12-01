import { NextRequest, NextResponse } from "next/server";
import { fetchWithTimeout } from "@/lib/fetch-timeout";
import { inspectTls } from "@/lib/ssl";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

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

const UA = { "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)" };

async function probe(id: string, name: string, purpose: string, endpoint: string, fn: () => Promise<string>): Promise<Probe> {
  const t0 = Date.now();
  try {
    const detail = await fn();
    return { id, name, purpose, endpoint, ok: true, latencyMs: Date.now() - t0, detail, error: null };
  } catch (e) {
    const err = e as Error;
    const msg = err.name === "AbortError" ? "request timed out" : err.message;
    return { id, name, purpose, endpoint, ok: false, latencyMs: Date.now() - t0, detail: "unavailable", error: msg };
  }
}

export async function GET(req: NextRequest) {
  const rl = rateLimit(req, { key: "sources", limit: 12, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }

  const probes = await Promise.all([
    probe("doh-cf", "Cloudflare DoH", "DNS records (A/AAAA/MX/NS/TXT/CAA/DMARC) + PTR", "cloudflare-dns.com", async () => {
      const r = await fetchWithTimeout("https://cloudflare-dns.com/dns-query?name=example.com&type=A", { headers: { accept: "application/dns-json", ...UA } }, 9000);
      if (!r.ok) throw new Error("HTTP " + r.status);
      const j = (await r.json()) as { Status?: number; Answer?: unknown[] };
      if (j.Status !== 0) throw new Error("resolver status " + j.Status);
      return (j.Answer?.length ?? 0) + " A record(s) for example.com";
    }),
    probe("doh-google", "Google DoH", "DNS fallback resolver", "dns.google", async () => {
      const r = await fetchWithTimeout("https://dns.google/resolve?name=example.com&type=A", { headers: UA }, 9000);
      if (!r.ok) throw new Error("HTTP " + r.status);
      const j = (await r.json()) as { Status?: number; Answer?: unknown[] };
      return (j.Answer?.length ?? 0) + " A record(s) for example.com";
    }),
    probe("crtsh", "crt.sh (CT logs)", "Subdomain discovery via Certificate Transparency", "crt.sh", async () => {
      const r = await fetchWithTimeout("https://crt.sh/?q=%25.example.com&output=json", { headers: { Accept: "application/json", ...UA } }, 20000);
      if (!r.ok) throw new Error("HTTP " + r.status);
      const text = await r.text();
      if (!text.trim() || text.trim() === "null") return "reachable (empty result set)";
      try {
        const arr = JSON.parse(text) as unknown[];
        return Array.isArray(arr) ? arr.length + " CT entries" : "reachable";
      } catch {
        throw new Error("non-JSON response (throttled?)");
      }
    }),
    probe("rdap", "RDAP (rdap.org)", "WHOIS-style registration data for domains and IPs", "rdap.org", async () => {
      const r = await fetchWithTimeout("https://rdap.org/domain/example.com", { headers: { Accept: "application/rdap+json", ...UA } }, 12000);
      if (r.status === 404) throw new Error("404 not found");
      if (!r.ok) throw new Error("HTTP " + r.status);
      const j = (await r.json()) as { ldhName?: string; status?: string[] };
      return (j.ldhName ?? "record") + " " + ((j.status ?? [])[0] ?? "");
    }),
    probe("ipwhois", "ipwho.is", "Public IP geolocation / ASN / ISP intelligence", "ipwho.is", async () => {
      const r = await fetchWithTimeout("https://ipwho.is/1.1.1.1", { headers: UA }, 10000);
      if (!r.ok) throw new Error("HTTP " + r.status);
      const j = (await r.json()) as { success?: boolean; country?: string; connection?: { asn?: number } };
      if (!j.success) throw new Error("lookup not successful");
      return j.country + " AS" + (j.connection?.asn ?? "?");
    }),
    probe("tls", "Direct TLS handshake", "Certificate / protocol / cipher inspection", "example.com:443", async () => {
      const r = await inspectTls("example.com", 443, 9000);
      if (r.status === "error") throw new Error(r.warnings.join("; ") || "handshake failed");
      return r.protocol + " • " + (r.cert?.issuerCN ?? "?");
    }),
    probe("http", "Outbound HTTP(S)", "Technology + header fingerprinting, email harvesting", "example.com", async () => {
      const r = await fetchWithTimeout("https://example.com", { headers: UA }, 10000);
      if (!r.ok) throw new Error("HTTP " + r.status);
      await r.arrayBuffer();
      return "HTTP " + r.status + " • server=" + (r.headers.get("server") ?? "n/a");
    }),
  ]);

  const online = probes.filter((p) => p.ok).length;
  return NextResponse.json(
    {
      ok: true,
      data: {
        probes,
        online,
        offline: probes.length - online,
        total: probes.length,
        checkedAt: new Date().toISOString(),
        averageLatencyMs: Math.round(probes.reduce((a, p) => a + p.latencyMs, 0) / (probes.length || 1)),
      },
    },
    { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
  );
}
