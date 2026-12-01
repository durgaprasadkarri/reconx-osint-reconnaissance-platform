import { NextRequest, NextResponse } from "next/server";
import { reverseDns } from "@/lib/doh";
import { isValidIP } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "iprev", limit: 30, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; ip?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const ip = (body.target ?? body.ip ?? "").trim().replace(/^\[|\]$/g, "");
  if (!ip || !isValidIP(ip)) {
    return NextResponse.json({ ok: false, error: `Invalid IP: "${ip}"` }, { status: 400 });
  }
  try {
    const r = await reverseDns(ip);
    return NextResponse.json({ ok: true, data: { ip, ptr: r.ptr, source: r.source, checkedAt: new Date().toISOString() } }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    return NextResponse.json({ ok: false, error: (e as Error).message }, { status: 502 });
  }
}
