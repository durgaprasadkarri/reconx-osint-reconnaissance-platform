import { NextRequest, NextResponse } from "next/server";
import { getRecentScans } from "@/lib/scan-store";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const limit = Math.min(parseInt(url.searchParams.get("limit") ?? "30", 10) || 30, 100);
  try {
    const rows = await getRecentScans(limit);
    return NextResponse.json({
      ok: true,
      data: rows.map((r) => ({
        id: r.id,
        target: r.target,
        username: r.username,
        scanType: r.scanType,
        status: r.status,
        findings: r.findingsCount,
        subdomains: r.subdomainsCount,
        ips: r.ipsCount,
        emails: r.emailsCount,
        phones: r.phonesCount,
        domains: r.domainsCount,
        durationMs: r.durationMs,
        createdAt: (r.createdAt as unknown as Date)?.toISOString?.() ?? String(r.createdAt),
        summary: r.summary,
      })),
    });
  } catch (e) {
    return NextResponse.json({ ok: false, error: (e as Error).message }, { status: 500 });
  }
}
