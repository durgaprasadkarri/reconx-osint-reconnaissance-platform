import { NextRequest, NextResponse } from "next/server";
import { validateEmails } from "@/lib/email-harvest";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "emailval", limit: 20, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Try again shortly." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { emails?: string[]; email?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const list = body.emails ?? (body.email ? [body.email] : []);
  if (!Array.isArray(list) || list.length === 0) {
    return NextResponse.json({ ok: false, error: "Provide emails: string[] (max 100)" }, { status: 400 });
  }
  if (list.length > 100) {
    return NextResponse.json({ ok: false, error: "Too many emails (max 100)" }, { status: 400 });
  }
  const result = await validateEmails(list.map(String));
  return NextResponse.json({ ok: true, data: result }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
}
