import { NextRequest, NextResponse } from "next/server";
import { queryDoH } from "@/lib/doh";
import { normalizeDomain } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

interface VerifyItem {
  subdomain: string;
  ips: string[];
  status: "resolves" | "no_records" | "error";
  error?: string;
  source?: string;
}

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "subverify", limit: 15, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Try again shortly." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { subdomains?: string[]; domain?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const list = (body.subdomains ?? []).map((s) => normalizeDomain(String(s))).filter(Boolean).slice(0, 200);
  if (list.length === 0) {
    return NextResponse.json({ ok: false, error: "Provide up to 200 subdomains to verify" }, { status: 400 });
  }

  const results: VerifyItem[] = [];
  const CONCURRENCY = 10;
  const queue = [...list];
  async function worker() {
    while (queue.length > 0) {
      const sub = queue.shift()!;
      try {
        const [a, aaaa] = await Promise.all([queryDoH(sub, "A").catch(() => ({ records: [] as string[], source: "" })), queryDoH(sub, "AAAA").catch(() => ({ records: [] as string[], source: "" }))]);
        const ips = [...a.records, ...aaaa.records];
        results.push({ subdomain: sub, ips, status: ips.length > 0 ? "resolves" : "no_records", source: a.source || aaaa.source || undefined });
      } catch (e) {
        results.push({ subdomain: sub, ips: [], status: "error", error: (e as Error).message });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, list.length) }, () => worker()));
  results.sort((a, b) => a.subdomain.localeCompare(b.subdomain));
  const resolved = results.filter((r) => r.status === "resolves").length;
  return NextResponse.json(
    { ok: true, data: { results, total: results.length, resolved, unresolved: results.length - resolved, verifiedAt: new Date().toISOString() } },
    { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
  );
}
