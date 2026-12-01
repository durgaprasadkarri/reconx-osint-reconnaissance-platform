import { NextRequest, NextResponse } from "next/server";
import { queryAllDns } from "@/lib/doh";
import { isValidDomain, normalizeDomain } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "dns", limit: 30, windowMs: 60_000 });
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
  try {
    const dns = await queryAllDns(domain);
    const ips = [...(dns.records.A ?? []), ...(dns.records.AAAA ?? [])];
    const durationMs = Date.now() - started;
    const saved = await saveScan({
      username: userFromReq(req),
      target: domain,
      scanType: "dns",
      status: "completed",
      result: dns,
      summary: { recordTypes: Object.keys(dns.records), ipCount: ips.length },
      ipsCount: ips.length,
      domainsCount: 1,
      durationMs,
    }).catch(() => null);
    return NextResponse.json({ ok: true, data: dns, scanId: saved?.id ?? null, durationMs }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    const msg = (e as Error).message;
    await saveScan({ username: userFromReq(req), target: domain, scanType: "dns", status: "failed", result: {}, error: msg, durationMs: Date.now() - started }).catch(() => null);
    return NextResponse.json({ ok: false, error: msg }, { status: 502 });
  }
}
