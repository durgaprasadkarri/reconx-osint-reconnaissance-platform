import { NextRequest, NextResponse } from "next/server";
import { stopPortJob, getPortJob } from "@/lib/ports";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  let body: { jobId?: string; id?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const id = (body.jobId ?? body.id ?? "").trim();
  if (!id) return NextResponse.json({ ok: false, error: "jobId required" }, { status: 400 });
  const job = getPortJob(id);
  if (!job) return NextResponse.json({ ok: false, error: "Job not found" }, { status: 404 });
  stopPortJob(id);
  return NextResponse.json({ ok: true, data: { id, status: getPortJob(id)?.status ?? "cancelled" } });
}
