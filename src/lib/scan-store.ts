import { desc, sql, eq } from "drizzle-orm";
import { db } from "@/db";
import { scans } from "@/db/schema";

export interface SaveScanInput {
  target: string;
  username?: string;
  scanType: string;
  status?: string;
  result?: unknown;
  summary?: unknown;
  findingsCount?: number;
  subdomainsCount?: number;
  ipsCount?: number;
  emailsCount?: number;
  phonesCount?: number;
  domainsCount?: number;
  durationMs?: number;
  error?: string | null;
}

export async function saveScan(input: SaveScanInput) {
  const rows = await db
    .insert(scans)
    .values({
      target: input.target.slice(0, 500),
      username: (input.username ?? "anonymous").slice(0, 40),
      scanType: input.scanType.slice(0, 50),
      status: (input.status ?? "completed").slice(0, 20),
      result: (input.result ?? {}) as object,
      summary: (input.summary ?? {}) as object,
      findingsCount: input.findingsCount ?? 0,
      subdomainsCount: input.subdomainsCount ?? 0,
      ipsCount: input.ipsCount ?? 0,
      emailsCount: input.emailsCount ?? 0,
      phonesCount: input.phonesCount ?? 0,
      domainsCount: input.domainsCount ?? 0,
      durationMs: input.durationMs ?? 0,
      error: input.error ?? null,
    })
    .returning();
  return rows[0];
}

export async function getRecentScans(limit = 20) {
  return db.select().from(scans).orderBy(desc(scans.createdAt)).limit(Math.min(limit, 100));
}

export async function getScanById(id: number) {
  const rows = await db.select().from(scans).where(eq(scans.id, id)).limit(1);
  return rows[0] ?? null;
}

export interface DashboardStats {
  totalScans: number;
  totalTargets: number;
  domainsDiscovered: number;
  subdomainsFound: number;
  ipsIdentified: number;
  emailsDiscovered: number;
  phonesDiscovered: number;
  issuesDetected: number;
  scansByType: Array<{ type: string; count: number }>;
  scansByDay: Array<{ day: string; count: number }>;
  recentScans: Array<{ id: number; target: string; username: string; scanType: string; status: string; createdAt: string; findings: number }>;
  topUsers: Array<{ username: string; count: number }>;
  savedTargets: number;
  destructiveActions: number;
}

export async function getDashboardStats(): Promise<DashboardStats> {
  const totalsRes = (await db.execute(sql`
    select
      count(*)::int as total_scans,
      count(distinct target)::int as total_targets,
      coalesce(sum(domains_count),0)::int as domains,
      coalesce(sum(subdomains_count),0)::int as subdomains,
      coalesce(sum(ips_count),0)::int as ips,
      coalesce(sum(emails_count),0)::int as emails,
      coalesce(sum(phones_count),0)::int as phones,
      coalesce(sum(findings_count),0)::int as issues
    from scans
  `)) as unknown as { rows: Array<{
    total_scans: number;
    total_targets: number;
    domains: number;
    subdomains: number;
    ips: number;
    emails: number;
    phones: number;
    issues: number;
  }> };
  const totals = totalsRes.rows ?? [];
  const t = totals[0] ?? { total_scans: 0, total_targets: 0, domains: 0, subdomains: 0, ips: 0, emails: 0, phones: 0, issues: 0 };

  const byType = ((await db.execute(sql`
    select scan_type as type, count(*)::int as count from scans group by scan_type order by count desc limit 12
  `)) as unknown as { rows: Array<{ type: string; count: number }> }).rows ?? [];

  const byDay = ((await db.execute(sql`
    select to_char(created_at, 'YYYY-MM-DD') as day, count(*)::int as count
    from scans
    where created_at > now() - interval '14 days'
    group by 1 order by 1 asc
  `)) as unknown as { rows: Array<{ day: string; count: number }> }).rows ?? [];

  const topUsers = ((await db.execute(sql`
    select username, count(*)::int as count from scans group by username order by count desc limit 8
  `)) as unknown as { rows: Array<{ username: string; count: number }> }).rows ?? [];

  const recent = await db.select().from(scans).orderBy(desc(scans.createdAt)).limit(8);

  const savedTargets = ((await db.execute(sql`select count(*)::int as c from targets`)) as unknown as { rows: Array<{ c: number }> }).rows?.[0]?.c ?? 0;
  const destructiveActions = ((await db.execute(sql`select count(*)::int as c from audit_log`)) as unknown as { rows: Array<{ c: number }> }).rows?.[0]?.c ?? 0;

  return {
    savedTargets,
    destructiveActions,
    totalScans: t.total_scans,
    totalTargets: t.total_targets,
    domainsDiscovered: t.domains,
    subdomainsFound: t.subdomains,
    ipsIdentified: t.ips,
    emailsDiscovered: t.emails,
    phonesDiscovered: t.phones,
    issuesDetected: t.issues,
    scansByType: byType,
    scansByDay: byDay,
    topUsers,
    recentScans: recent.map((r) => ({
      id: r.id,
      target: r.target,
      username: r.username ?? "anonymous",
      scanType: r.scanType,
      status: r.status ?? "completed",
      createdAt: (r.createdAt as unknown as Date)?.toISOString?.() ?? String(r.createdAt),
      findings: r.findingsCount ?? 0,
    })),
  };
}
