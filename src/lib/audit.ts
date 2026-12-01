import { desc } from "drizzle-orm";
import { db } from "@/db";
import { audit } from "@/db/schema";

/** Records destructive / privileged actions so operators keep a trail of data changes. */
export async function recordAudit(username: string, action: string, detail?: string): Promise<void> {
  try {
    await db.insert(audit).values({
      username: (username || "anonymous").slice(0, 40),
      action: action.slice(0, 60),
      detail: (detail ?? null) as string | null,
    });
  } catch {
    /* audit must never break the primary operation */
  }
}

export async function recentAudit(limit = 50) {
  const rows = await db.select().from(audit).orderBy(desc(audit.createdAt)).limit(Math.min(limit, 200));
  return rows.map((r) => ({
    id: r.id,
    username: r.username,
    action: r.action,
    detail: r.detail,
    createdAt: (r.createdAt as unknown as Date)?.toISOString?.() ?? String(r.createdAt),
  }));
}
