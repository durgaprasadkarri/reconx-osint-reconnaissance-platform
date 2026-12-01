import { NextRequest, NextResponse } from "next/server";
import { PORT_PROFILES, getPortJob, startPortScanJob } from "@/lib/ports";
import { validatePortList } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

// POST { target, ports?, profile?, timeoutMs?, concurrency? } -> start job
export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "portscan", limit: 10, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded. Port scans are limited to 10/minute." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; ports?: unknown; profile?: string; timeoutMs?: number; concurrency?: number };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const target = (body.target ?? "").trim();
  if (!target) return NextResponse.json({ ok: false, error: "Target is required (localhost or private lab IP/hostname)" }, { status: 400 });

  let ports: number[];
  if (body.ports !== undefined && body.ports !== null && body.ports !== "") {
    const v = validatePortList(body.ports, 100);
    if (v.error) return NextResponse.json({ ok: false, error: v.error }, { status: 400 });
    ports = v.ports;
  } else if (body.profile && PORT_PROFILES[body.profile]) {
    ports = PORT_PROFILES[body.profile];
  } else {
    ports = PORT_PROFILES.quick;
  }

  try {
    const { job, validation } = await startPortScanJob(target, ports, { timeoutMs: body.timeoutMs, concurrency: body.concurrency });
    return NextResponse.json({ ok: true, data: { jobId: job.id, target: job.target, resolvedIp: job.resolvedIp, total: job.total, status: job.status, reason: validation.reason } }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    return NextResponse.json({ ok: false, error: (e as Error).message }, { status: 403 });
  }
}

// GET ?jobId=xxx -> poll status
export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const jobId = url.searchParams.get("jobId") ?? url.searchParams.get("id") ?? "";
  if (!jobId) {
    return NextResponse.json({ ok: false, error: "jobId query parameter required" }, { status: 400 });
  }
  const job = getPortJob(jobId);
  if (!job) return NextResponse.json({ ok: false, error: "Scan job not found (may have expired)" }, { status: 404 });

  // Persist completed jobs once
  if ((job.status === "completed" || job.status === "cancelled") && !(job as unknown as { _saved?: boolean })._saved) {
    (job as unknown as { _saved?: boolean })._saved = true;
    const openPorts = job.results.filter((r) => r.status === "open");
    await saveScan({
      username: userFromReq(req),
      target: job.target,
      scanType: "ports",
      status: job.status,
      result: job,
      summary: { open: openPorts.map((p) => p.port), openCount: openPorts.length, total: job.total },
      findingsCount: openPorts.length,
      ipsCount: 1,
      durationMs: job.finishedAt && job.startedAt ? +new Date(job.finishedAt) - +new Date(job.startedAt) : 0,
    }).catch(() => null);
  }

  return NextResponse.json({
    ok: true,
    data: {
      id: job.id,
      target: job.target,
      resolvedIp: job.resolvedIp,
      status: job.status,
      total: job.total,
      completed: job.completed,
      progress: job.total ? Math.round((job.completed / job.total) * 100) : 0,
      openCount: job.openCount,
      results: job.results,
      startedAt: job.startedAt,
      finishedAt: job.finishedAt,
      error: job.error,
    },
  });
}
