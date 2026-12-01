import { NextRequest, NextResponse } from "next/server";
import { eq, sql } from "drizzle-orm";
import { db } from "@/db";
import { scans, targets } from "@/db/schema";
import { userFromReq } from "@/lib/user";
import { recordAudit } from "@/lib/audit";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

/**
 * Destructive data deletion.
 * scope=mine  -> only scans belonging to the requesting username (default)
 * scope=all   -> every stored scan (requires confirm=true)
 * what=scans|targets|all (default scans)
 */
export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "clear", limit: 10, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }

  let body: { scope?: string; what?: string; confirm?: boolean; username?: string };
  try {
    body = await req.json();
  } catch {
    body = {};
  }

  const operator = body.username?.trim() || userFromReq(req);
  const scope = (body.scope ?? "mine").toLowerCase();
  const what = (body.what ?? "scans").toLowerCase();

  if (!["mine", "all"].includes(scope)) {
    return NextResponse.json({ ok: false, error: "scope must be 'mine' or 'all'" }, { status: 400 });
  }
  if (!["scans", "targets", "all"].includes(what)) {
    return NextResponse.json({ ok: false, error: "what must be 'scans', 'targets' or 'all'" }, { status: 400 });
  }
  if (scope === "all" && body.confirm !== true) {
    return NextResponse.json(
      { ok: false, error: "Deleting ALL stored data requires confirm=true." },
      { status: 400 }
    );
  }

  const result: Record<string, number> = {};

  if (what === "scans" || what === "all") {
    if (scope === "all") {
      const n = await db.execute(sql`select count(*)::int as c from scans`);
      const count = (n as unknown as { rows: Array<{ c: number }> }).rows?.[0]?.c ?? 0;
      await db.execute(sql`delete from scans`);
      result.scansDeleted = count;
    } else {
      const rows = await db.delete(scans).where(eq(scans.username, operator)).returning({ id: scans.id });
      result.scansDeleted = rows.length;
    }
  }

  if (what === "targets" || what === "all") {
    if (scope === "all") {
      const n = await db.execute(sql`select count(*)::int as c from targets`);
      const count = (n as unknown as { rows: Array<{ c: number }> }).rows?.[0]?.c ?? 0;
      await db.execute(sql`delete from targets`);
      result.targetsDeleted = count;
    } else {
      const rows = await db.delete(targets).where(eq(targets.username, operator)).returning({ id: targets.id });
      result.targetsDeleted = rows.length;
    }
  }

  await recordAudit(operator, scope === "all" ? "clear_all_data" : "clear_my_data", JSON.stringify({ what, ...result }));

  return NextResponse.json(
    {
      ok: true,
      data: { scope, what, operator, ...result },
      message: `Deleted ${result.scansDeleted ?? 0} scan record(s) and ${result.targetsDeleted ?? 0} saved target(s) for scope "${scope}".`,
    },
    { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) }
  );
}
