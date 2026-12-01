import { NextRequest, NextResponse } from "next/server";
import { detectTechnologies } from "@/lib/tech";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "headers", limit: 20, windowMs: 60_000 });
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
  if (!target) return NextResponse.json({ ok: false, error: "Target required" }, { status: 400 });
  try {
    const data = await detectTechnologies(target);
    return NextResponse.json(
      {
        ok: true,
        data: {
          target: data.target,
          finalUrl: data.finalUrl,
          httpStatus: data.httpStatus,
          headers: data.headers,
          securityHeaders: data.securityHeaders,
          cookies: data.cookies,
          httpsAvailable: data.httpsAvailable,
          checkedAt: data.checkedAt,
        },
      },
      { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
    );
  } catch (e) {
    return NextResponse.json({ ok: false, error: (e as Error).message }, { status: 502 });
  }
}
