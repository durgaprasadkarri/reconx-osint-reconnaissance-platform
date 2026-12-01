import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { getScanById } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";
import { recordAudit } from "@/lib/audit";

export const dynamic = "force-dynamic";

export async function GET(_req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const num = parseInt(id, 10);
  if (!Number.isInteger(num)) return NextResponse.json({ ok: false, error: "Invalid scan id" }, { status: 400 });
  const row = await getScanById(num);
  if (!row) return NextResponse.json({ ok: false, error: "Scan not found" }, { status: 404 });
  return NextResponse.json({
    ok: true,
    data: {
      id: row.id,
      target: row.target,
      username: row.username,
      scanType: row.scanType,
      status: row.status,
      result: row.result,
      summary: row.summary,
      findings: row.findingsCount,
      createdAt: (row.createdAt as unknown as Date)?.toISOString?.() ?? String(row.createdAt),
      durationMs: row.durationMs,
      error: row.error,
    },
  });
}

/** DELETE a single stored scan. If ?user= is supplied it must match the record owner. */
export async function DELETE(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const num = parseInt(id, 10);
  if (!Number.isInteger(num)) return NextResponse.json({ ok: false, error: "Invalid scan id" }, { status: 400 });

  const row = await getScanById(num);
  if (!row) return NextResponse.json({ ok: false, error: "Scan not found" }, { status: 404 });

  const url = new URL(req.url);
  const requestedUser = (url.searchParams.get("user") ?? "").trim();
  const operator = userFromReq(req);

  if (requestedUser && requestedUser !== row.username) {
    return NextResponse.json(
      { ok: false, error: `Refused: scan #${num} belongs to "${row.username}", not "${requestedUser}".` },
      { status: 403 }
    );
  }

  await db.delete(scans).where(eq(scans.id, num));
  await recordAudit(operator, "delete_scan", `#${num} (${row.scanType}) target=${row.target} owner=${row.username}`);

  return NextResponse.json({ ok: true, data: { deletedId: num, target: row.target, scanType: row.scanType, deletedBy: operator } });
}
