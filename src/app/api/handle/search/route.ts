import { NextRequest, NextResponse } from "next/server";
import { HANDLE_SAFETY, searchHandle, validateHandle, PLATFORMS } from "@/lib/handle-check";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";
import { recordAudit } from "@/lib/audit";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

/**
 * POST /api/handle/search
 * { handle, platforms?: string[], attest: true }
 *
 * Checks whether a handle exists on public platforms. Intended for brand-protection /
 * impersonation detection and authorized assessments. Requires an explicit attestation,
 * is rate-limited hard (deterrent to bulk enumeration), and every search is audited.
 */
export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "handle", limit: 6, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json(
      { ok: false, error: "Rate limit exceeded — handle searches are limited to 6 per minute to deter bulk enumeration." },
      { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
    );
  }

  let body: { handle?: string; username?: string; platforms?: unknown; attest?: boolean };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }

  if (body.attest !== true) {
    return NextResponse.json(
      {
        ok: false,
        error: "Authorized-use attestation required. Confirm you are checking your own organization's handle, a suspected impersonator of it, or a handle you are engaged to assess.",
        safety: HANDLE_SAFETY,
      },
      { status: 400 }
    );
  }

  const { handle, error } = validateHandle(String(body.handle ?? body.username ?? ""));
  if (!handle) {
    return NextResponse.json({ ok: false, error: error || "Invalid handle" }, { status: 400 });
  }

  let platforms: string[] | undefined;
  if (Array.isArray(body.platforms) && body.platforms.length > 0) {
    const valid = new Set(PLATFORMS.map((p) => p.id));
    platforms = body.platforms.map(String).filter((id) => valid.has(id)).slice(0, 60);
    if (platforms.length === 0) {
      return NextResponse.json({ ok: false, error: "None of the requested platform ids are supported" }, { status: 400 });
    }
  }

  const operator = userFromReq(req);
  try {
    const data = await searchHandle(handle, { platforms });
    const saved = await saveScan({
      username: operator,
      target: `@${handle}`,
      scanType: "handle",
      status: "completed",
      result: data,
      summary: { found: data.found, total: data.total, coveragePct: data.coveragePct, counts: data.counts },
      findingsCount: data.found,
      durationMs: data.durationMs,
    }).catch(() => null);

    await recordAudit(
      operator,
      "handle_search",
      `@${handle} → found ${data.found}/${data.total} (blocked ${data.counts.blocked}, inconclusive ${data.counts.inconclusive})`
    );

    return NextResponse.json(
      { ok: true, data, scanId: saved?.id ?? null, durationMs: data.durationMs },
      { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
    );
  } catch (e) {
    const msg = (e as Error).message;
    await saveScan({ username: operator, target: `@${handle}`, scanType: "handle", status: "failed", result: {}, error: msg }).catch(() => null);
    return NextResponse.json({ ok: false, error: msg }, { status: 502 });
  }
}
