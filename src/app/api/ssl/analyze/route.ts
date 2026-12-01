import { NextRequest, NextResponse } from "next/server";
import { inspectTls } from "@/lib/ssl";
import { isValidDomain, isValidIP, normalizeDomain } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "ssl", limit: 20, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; host?: string; port?: number };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const raw = (body.target ?? body.host ?? "").trim();
  const host = raw.includes("://") ? (() => { try { return new URL(raw).hostname; } catch { return raw; } })() : normalizeDomain(raw) || raw;
  const port = body.port ?? 443;
  if (!host) return NextResponse.json({ ok: false, error: "Target host required" }, { status: 400 });
  if (!isValidDomain(host) && !isValidIP(host)) {
    return NextResponse.json({ ok: false, error: `Invalid host: "${raw}"` }, { status: 400 });
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return NextResponse.json({ ok: false, error: "Invalid port (1-65535)" }, { status: 400 });
  }
  try {
    const data = await inspectTls(host, port);
    const durationMs = Date.now() - started;
    const issueCount = data.warnings.length + (data.status === "valid" ? 0 : 1);
    const saved = await saveScan({
      username: userFromReq(req),
      target: `${host}:${port}`,
      scanType: "ssl",
      status: data.status === "error" ? "failed" : "completed",
      result: data,
      summary: { status: data.status, protocol: data.protocol, issuer: data.cert?.issuerCN ?? null },
      findingsCount: issueCount,
      domainsCount: 1,
      durationMs,
    }).catch(() => null);
    if (data.status === "error") {
      return NextResponse.json({ ok: false, error: data.warnings.join(" | ") || "TLS analysis failed", data, scanId: saved?.id ?? null }, { status: 502 });
    }
    return NextResponse.json({ ok: true, data, scanId: saved?.id ?? null, durationMs }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  } catch (e) {
    const msg = (e as Error).message;
    await saveScan({ username: userFromReq(req), target: `${host}:${port}`, scanType: "ssl", status: "failed", result: {}, error: msg, durationMs: Date.now() - started }).catch(() => null);
    return NextResponse.json({ ok: false, error: msg }, { status: 502 });
  }
}
