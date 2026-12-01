import { NextRequest, NextResponse } from "next/server";
import { AVATAR_SOURCES, PHOTO_SAFETY, searchPhotos, validateHandle } from "@/lib/photo-search";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";
import { recordAudit } from "@/lib/audit";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

/**
 * POST /api/photo/search
 * { handle, reference?: dataURL, sources?: string[], attest: true }
 *
 * Retrieves the PUBLIC profile image for an attested handle across supported platforms and
 * reduces each to a fingerprint (SHA-256 + dimensions + perceptual hashes). With a reference
 * image (your own brand mark) it reports similarity so impersonation can be spotted.
 * No reverse-image web search, no facial recognition, no person identification, no storage.
 */
export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "photo", limit: 5, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json(
      { ok: false, error: "Rate limit exceeded — photo match searches are limited to 5 per minute." },
      { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
    );
  }

  let body: { handle?: string; username?: string; reference?: string; sources?: unknown; attest?: boolean };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }

  if (body.attest !== true) {
    return NextResponse.json(
      {
        ok: false,
        error: "Authorized-use attestation required. Confirm the handle belongs to your organization, is a suspected impersonator of it, or is in scope of an engagement.",
        safety: PHOTO_SAFETY,
      },
      { status: 400 }
    );
  }

  const { handle, error } = validateHandle(String(body.handle ?? body.username ?? ""));
  if (!handle) {
    return NextResponse.json({ ok: false, error: error || "Invalid handle" }, { status: 400 });
  }

  let sources: string[] | undefined;
  if (Array.isArray(body.sources) && body.sources.length > 0) {
    const valid = new Set(AVATAR_SOURCES.map((s) => s.id));
    sources = body.sources.map(String).filter((id) => valid.has(id)).slice(0, 30);
    if (sources.length === 0) {
      return NextResponse.json({ ok: false, error: "None of the requested source ids are supported" }, { status: 400 });
    }
  }

  let reference: string | null = null;
  if (body.reference !== undefined && body.reference !== null && body.reference !== "") {
    if (typeof body.reference !== "string" || !/^data:image\/(png|jpeg|jpg|webp|gif|avif);base64,[A-Za-z0-9+/=]+$/i.test(body.reference.trim())) {
      return NextResponse.json(
        { ok: false, error: "Reference image must be a base64 data URL of type PNG, JPEG, WEBP, GIF or AVIF (it is used for comparison, so it cannot be ignored silently)." },
        { status: 400 }
      );
    }
    reference = body.reference.trim();
  }
  const operator = userFromReq(req);

  try {
    const data = await searchPhotos(handle, { sources, referenceDataUrl: reference });
    const saved = await saveScan({
      username: operator,
      target: `@${handle}`,
      scanType: "photo",
      status: "completed",
      result: data,
      summary: {
        imagesFound: data.imagesFound,
        matches: data.matches,
        referenceSupplied: data.reference.supplied,
        counts: data.counts,
      },
      findingsCount: data.matches,
      durationMs: data.durationMs,
    }).catch(() => null);

    await recordAudit(
      operator,
      "photo_match",
      `@${handle} → ${data.imagesFound} profile image(s) across ${data.total} source(s)` +
        (data.reference.supplied ? `, ${data.matches} match(es) vs supplied reference` : ", no reference supplied")
    );

    return NextResponse.json({ ok: true, data, scanId: saved?.id ?? null, durationMs: data.durationMs }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    const msg = (e as Error).message;
    await saveScan({ username: operator, target: `@${handle}`, scanType: "photo", status: "failed", result: {}, error: msg }).catch(() => null);
    return NextResponse.json({ ok: false, error: msg }, { status: 502 });
  }
}
