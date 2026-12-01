import { NextRequest, NextResponse } from "next/server";
import { detectTechnologies } from "@/lib/tech";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "tech", limit: 15, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; url?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const target = (body.target ?? body.url ?? "").trim();
  if (!target) return NextResponse.json({ ok: false, error: "Target URL or domain required" }, { status: 400 });
  try {
    const data = await detectTechnologies(target);
    const durationMs = Date.now() - started;
    const missingHeaders = data.securityHeaders.filter((h) => !h.present).length;
    const saved = await saveScan({
      username: userFromReq(req),
      target: data.target,
      scanType: "tech",
      status: "completed",
      result: data,
      summary: { server: data.server, frameworks: data.frameworkIndicators, cms: data.cmsIndicators, missingHeaders },
      findingsCount: missingHeaders,
      domainsCount: 1,
      durationMs,
    }).catch(() => null);
    return NextResponse.json({ ok: true, data, scanId: saved?.id ?? null, durationMs }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    const msg = (e as Error).message;
    await saveScan({ username: userFromReq(req), target, scanType: "tech", status: "failed", result: {}, error: msg, durationMs: Date.now() - started }).catch(() => null);
    return NextResponse.json({ ok: false, error: msg }, { status: 502 });
  }
}
