import { NextRequest, NextResponse } from "next/server";
import { queryAllDns } from "@/lib/doh";
import { fetchRdapDomain } from "@/lib/rdap";
import { isValidDomain, normalizeDomain } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "domain", limit: 20, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Try again shortly." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; domain?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const raw = (body.target ?? body.domain ?? "").trim();
  const domain = normalizeDomain(raw);
  if (!domain || !isValidDomain(domain)) {
    return NextResponse.json({ ok: false, error: `Invalid domain: "${raw}". Enter a fully-qualified domain like example.com` }, { status: 400 });
  }

  const [dnsRes, whoisRes] = await Promise.allSettled([queryAllDns(domain), fetchRdapDomain(domain)]);
  const dns = dnsRes.status === "fulfilled" ? dnsRes.value : null;
  const whois = whoisRes.status === "fulfilled" ? whoisRes.value : null;
  const errors: string[] = [];
  if (dnsRes.status === "rejected") errors.push(`DNS: ${(dnsRes.reason as Error)?.message ?? "failed"}`);
  if (whoisRes.status === "rejected") errors.push(`WHOIS/RDAP: ${(whoisRes.reason as Error)?.message ?? "failed"}`);

  if (!dns && !whois) {
    await saveScan({ username: userFromReq(req), target: domain, scanType: "domain", status: "failed", result: { errors }, error: errors.join(" | "), durationMs: Date.now() - started }).catch(() => null);
    return NextResponse.json({ ok: false, error: errors.join(" | ") || "All lookups failed" }, { status: 502 });
  }

  const ips = [...(dns?.records.A ?? []), ...(dns?.records.AAAA ?? [])];
  const nameservers = whois?.nameservers?.length ? whois.nameservers : dns?.records.NS ?? [];
  const data = {
    domain,
    registrar: whois?.registrar ?? null,
    creationDate: whois?.creationDate ?? null,
    expirationDate: whois?.expirationDate ?? null,
    updatedDate: whois?.updatedDate ?? null,
    status: whois?.status ?? [],
    nameservers,
    dns: dns?.records ?? {},
    dnsSources: dns?.sources ?? {},
    dnsErrors: dns?.errors ?? {},
    ips,
    whoisSource: whois?.source ?? null,
    partialErrors: errors,
    scannedAt: new Date().toISOString(),
  };
  const durationMs = Date.now() - started;
  const saved = await saveScan({
      username: userFromReq(req),
    target: domain,
    scanType: "domain",
    status: errors.length > 0 ? "partial" : "completed",
    result: data,
    summary: { ips: ips.length, nameservers: nameservers.length, registrar: whois?.registrar ?? null },
    ipsCount: ips.length,
    domainsCount: 1,
    durationMs,
  }).catch(() => null);

  return NextResponse.json(
    { ok: true, data, scanId: saved?.id ?? null, durationMs, warnings: errors },
    { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
  );
}
