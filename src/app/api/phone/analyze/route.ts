import { NextRequest, NextResponse } from "next/server";
import { analyzePhone, SAFETY_NOTE } from "@/lib/phone";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "phone", limit: 40, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Try again shortly." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }

  let body: { target?: string; phone?: string; number?: string; region?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }

  const raw = (body.target ?? body.phone ?? body.number ?? "").trim();
  if (!raw) {
    return NextResponse.json({ ok: false, error: "Phone number is required (e.g. +44 20 7183 8750 or +1 415 555 2671)" }, { status: 400 });
  }
  if (raw.replace(/\D/g, "").length > 17) {
    return NextResponse.json({ ok: false, error: "Input too long to be a phone number" }, { status: 400 });
  }

  const region = (body.region ?? "").trim().toUpperCase();
  const regionHint = /^[A-Z]{2}$/.test(region) ? region : null;

  const data = analyzePhone(raw, regionHint);
  const durationMs = Date.now() - started;

  const saved = await saveScan({
    username: userFromReq(req),
    target: data.e164 ?? raw,
    scanType: "phone",
    status: data.parseable ? "completed" : "failed",
    result: data,
    summary: {
      country: data.countryIso,
      type: data.numberType,
      valid: data.valid,
      geocoding: data.geocoding,
    },
    phonesCount: data.parseable ? 1 : 0,
    findingsCount: data.parseable && !data.valid ? 1 : 0,
    durationMs,
    error: data.error,
  }).catch(() => null);

  if (!data.parseable) {
    return NextResponse.json(
      { ok: false, error: data.error || "Could not parse phone number", data, scanId: saved?.id ?? null },
      { status: 422 }
    );
  }

  return NextResponse.json(
    { ok: true, data: { ...data, safetyNote: SAFETY_NOTE }, scanId: saved?.id ?? null, durationMs },
    { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
  );
}
