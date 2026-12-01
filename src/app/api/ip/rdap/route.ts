import { NextRequest, NextResponse } from "next/server";
import { fetchRdapIp } from "@/lib/rdap";
import { isValidIP } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "iprdap", limit: 20, windowMs: 60_000 });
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
    const data = await fetchRdapIp(ip);
    const durationMs = Date.now() - started;
    const saved = await saveScan({ username: userFromReq(req), target: ip, scanType: "ip-rdap", status: "completed", result: data, summary: { handle: data.handle, name: data.name }, ipsCount: 1, durationMs }).catch(() => null);
    return NextResponse.json({ ok: true, data, scanId: saved?.id ?? null, durationMs }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    const msg = (e as Error).message;
    await saveScan({ username: userFromReq(req), target: ip, scanType: "ip-rdap", status: "failed", result: {}, error: msg, durationMs: Date.now() - started }).catch(() => null);
    return NextResponse.json({ ok: false, error: msg }, { status: 502 });
  }
}
