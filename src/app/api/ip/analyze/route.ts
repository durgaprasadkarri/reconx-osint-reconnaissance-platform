import { NextRequest, NextResponse } from "next/server";
import { fetchIpIntel } from "@/lib/rdap";
import { reverseDns } from "@/lib/doh";
import { isValidIP } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "ipanalyze", limit: 20, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Try again shortly." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; ip?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const ip = (body.target ?? body.ip ?? "").trim().replace(/^\[|\]$/g, "");
  if (!ip || !isValidIP(ip)) {
    return NextResponse.json({ ok: false, error: `Invalid IP address: "${ip}". Enter a public IPv4 or IPv6 address.` }, { status: 400 });
  }
  const [intelRes, ptrRes] = await Promise.allSettled([fetchIpIntel(ip), reverseDns(ip)]);
  const intel = intelRes.status === "fulfilled" ? intelRes.value : null;
  const ptr = ptrRes.status === "fulfilled" ? ptrRes.value : { ptr: [] as string[], source: "unavailable" };
  const errors: string[] = [];
  if (intelRes.status === "rejected") errors.push(`IP intelligence: ${(intelRes.reason as Error)?.message}`);
  if (ptrRes.status === "rejected") errors.push(`Reverse DNS: ${(ptrRes.reason as Error)?.message}`);

  if (!intel) {
    await saveScan({ username: userFromReq(req), target: ip, scanType: "ip", status: "failed", result: { errors }, error: errors.join(" | "), durationMs: Date.now() - started }).catch(() => null);
    return NextResponse.json({ ok: false, error: errors.join(" | ") || "IP lookup failed" }, { status: 502 });
  }
  const data = { ...intel, reverseDns: ptr.ptr, reverseSource: ptr.source, partialErrors: errors, analyzedAt: new Date().toISOString() };
  const durationMs = Date.now() - started;
  const saved = await saveScan({
      username: userFromReq(req),
    target: ip,
    scanType: "ip",
    status: errors.length ? "partial" : "completed",
    result: data,
    summary: { asn: intel.asn, country: intel.country, isp: intel.isp },
    ipsCount: 1,
    durationMs,
  }).catch(() => null);
  return NextResponse.json({ ok: true, data, scanId: saved?.id ?? null, durationMs, warnings: errors }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
}
