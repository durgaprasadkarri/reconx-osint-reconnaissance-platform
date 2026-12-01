import { NextRequest, NextResponse } from "next/server";
import { validatePhones } from "@/lib/phone";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "phoneval", limit: 30, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Try again shortly." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }

  let body: { phones?: string[]; phone?: string; list?: string; region?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }

  let list: string[] = [];
  if (Array.isArray(body.phones)) list = body.phones.map(String);
  else if (body.phone) list = [String(body.phone)];
  else if (typeof body.list === "string") list = body.list.split(/[\n,;]/).map((s) => s.trim()).filter(Boolean);

  if (list.length === 0) {
    return NextResponse.json({ ok: false, error: "Provide phones: string[] (max 100) or a newline/comma separated list" }, { status: 400 });
  }
  if (list.length > 100) {
    return NextResponse.json({ ok: false, error: "Too many numbers (max 100 per request)" }, { status: 400 });
  }

  const region = (body.region ?? "").trim().toUpperCase();
  const result = validatePhones(list, /^[A-Z]{2}$/.test(region) ? region : null);

  return NextResponse.json(
    {
      ok: true,
      data: {
        ...result,
        total: result.results.length,
        valid: result.results.filter((r) => r.valid).length,
        possibleOnly: result.results.filter((r) => !r.valid && r.possible).length,
        invalid: result.results.filter((r) => !r.valid && !r.possible).length,
      },
    },
    { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
  );
}
