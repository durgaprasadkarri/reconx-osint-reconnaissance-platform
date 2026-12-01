import { NextRequest, NextResponse } from "next/server";
import { desc, eq } from "drizzle-orm";
import { db } from "@/db";
import { targets } from "@/db/schema";
import { isValidDomain, isValidIP, normalizeDomain } from "@/lib/validate";
import { userFromReq } from "@/lib/user";
import { recordAudit } from "@/lib/audit";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const user = (url.searchParams.get("user") ?? "").trim() || userFromReq(req);
  const scope = url.searchParams.get("scope") === "all" ? "all" : "mine";
  const rows = scope === "all"
    ? await db.select().from(targets).orderBy(desc(targets.createdAt)).limit(200)
    : await db.select().from(targets).where(eq(targets.username, user)).orderBy(desc(targets.createdAt)).limit(200);

  return NextResponse.json({
    ok: true,
    data: rows.map((r) => ({
      id: r.id,
      name: r.name,
      kind: r.kind,
      note: r.note,
      username: r.username,
      lastScanAt: r.lastScanAt ? (r.lastScanAt as unknown as Date).toISOString() : null,
      lastScanStatus: r.lastScanStatus,
      createdAt: (r.createdAt as unknown as Date)?.toISOString?.() ?? String(r.createdAt),
    })),
  });
}

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "targets", limit: 40, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { name?: string; target?: string; note?: string; kind?: string; username?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const raw = (body.name ?? body.target ?? "").trim();
  const name = isValidIP(raw) ? raw : normalizeDomain(raw);
  if (!name) return NextResponse.json({ ok: false, error: "Target is required" }, { status: 400 });
  const kind = isValidIP(name) ? "ip" : isValidDomain(name) ? "domain" : "other";
  if (kind === "other") {
    return NextResponse.json({ ok: false, error: `"${raw}" is neither a valid domain nor a valid IP address.` }, { status: 400 });
  }
  const username = body.username?.trim().slice(0, 40) || userFromReq(req);

  const existing = await db.select().from(targets).where(eq(targets.name, name)).limit(1);
  if (existing[0] && existing[0].username === username) {
    return NextResponse.json({ ok: false, error: `${name} is already in your watchlist.` }, { status: 409 });
  }

  const rows = await db
    .insert(targets)
    .values({ name: name.slice(0, 253), kind, note: (body.note ?? null) as string | null, username })
    .returning();
  const r = rows[0];
  await recordAudit(username, "watchlist_add", name);

  return NextResponse.json({
    ok: true,
    data: {
      id: r.id,
      name: r.name,
      kind: r.kind,
      note: r.note,
      username: r.username,
      createdAt: (r.createdAt as unknown as Date)?.toISOString?.() ?? String(r.createdAt),
    },
  }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
}

export async function DELETE(req: NextRequest) {
  const url = new URL(req.url);
  const idParam = url.searchParams.get("id");
  const username = (url.searchParams.get("user") ?? "").trim() || userFromReq(req);

  if (!idParam) {
    return NextResponse.json({ ok: false, error: "id query parameter required" }, { status: 400 });
  }
  const id = parseInt(idParam, 10);
  if (!Number.isInteger(id)) return NextResponse.json({ ok: false, error: "Invalid id" }, { status: 400 });

  const existing = await db.select().from(targets).where(eq(targets.id, id)).limit(1);
  const row = existing[0];
  if (!row) return NextResponse.json({ ok: false, error: "Target not found" }, { status: 404 });

  await db.delete(targets).where(eq(targets.id, id));
  await recordAudit(username, "watchlist_delete", `${row.name} (#${id})`);

  return NextResponse.json({ ok: true, data: { deletedId: id, name: row.name } });
}
