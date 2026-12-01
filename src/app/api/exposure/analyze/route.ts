import { NextRequest, NextResponse } from "next/server";
import { analyzeExposure } from "@/lib/exposure";
import { queryAllDns } from "@/lib/doh";
import { inspectTls } from "@/lib/ssl";
import { detectTechnologies } from "@/lib/tech";
import { fetchCtSubdomains } from "@/lib/crtsh";
import { isValidDomain, normalizeDomain } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";
import { readBodyCapped, safeFetch } from "@/lib/fetch-timeout";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "exposure", limit: 10, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; domain?: string; data?: Record<string, unknown> };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }
  const raw = (body.target ?? body.domain ?? "").trim();
  const domain = normalizeDomain(raw);
  if (!domain || !isValidDomain(domain)) {
    return NextResponse.json({ ok: false, error: `Invalid domain: "${raw}"` }, { status: 400 });
  }

  // If caller supplies collected data, use it; otherwise gather fresh signals.
  let dns: { records: Record<string, string[]> } | null = null;
  let ssl: Parameters<typeof analyzeExposure>[0]["ssl"] = null;
  let tech: Parameters<typeof analyzeExposure>[0]["tech"] = null;
  let subdomains: { count?: number; subdomains?: string[] } | null = null;
  let htmlSnippet: string | null = null;
  const collectionErrors: string[] = [];

  const supplied = body.data as unknown as { dns?: unknown; ssl?: unknown; tech?: unknown; subdomains?: unknown; emails?: unknown; htmlSnippet?: unknown } | undefined;

  if (supplied && (supplied.dns || supplied.ssl || supplied.tech)) {
    dns = (supplied.dns as { records: Record<string, string[]> } | undefined) ?? null;
    // supplied dns may be full AllDnsResult
    ssl = (supplied.ssl as Parameters<typeof analyzeExposure>[0]["ssl"]) ?? null;
    tech = (supplied.tech as Parameters<typeof analyzeExposure>[0]["tech"]) ?? null;
    subdomains = (supplied.subdomains as { count?: number; subdomains?: string[] }) ?? null;
  } else {
    const [dnsRes, sslRes, techRes, ctRes] = await Promise.allSettled([
      queryAllDns(domain),
      inspectTls(domain, 443),
      detectTechnologies(domain),
      fetchCtSubdomains(domain),
    ]);
    if (dnsRes.status === "fulfilled") dns = { records: dnsRes.value.records };
    else collectionErrors.push(`DNS: ${(dnsRes.reason as Error)?.message}`);
    if (sslRes.status === "fulfilled") {
      const s = sslRes.value;
      ssl = { status: s.status, protocol: s.protocol, authorized: s.authorized, authorizationError: s.authorizationError, cert: s.cert ? { validTo: s.cert.validTo, daysUntilExpiry: s.cert.daysUntilExpiry, issuerCN: s.cert.issuerCN, subjectCN: s.cert.subjectCN } : null, warnings: s.warnings };
    } else collectionErrors.push(`SSL: ${(sslRes.reason as Error)?.message}`);
    if (techRes.status === "fulfilled") {
      const t = techRes.value;
      tech = { httpsAvailable: t.httpsAvailable, server: t.server, poweredBy: t.poweredBy, generator: t.generator, securityHeaders: t.securityHeaders, finalUrl: t.finalUrl };
      // fetch small snippet for dev-indicator analysis
      try {
        const { res } = await safeFetch(`https://${domain}`, { headers: { "User-Agent": "ReconX/1.0" } }, { timeoutMs: 8000, maxRedirects: 2 });
        htmlSnippet = (await readBodyCapped(res, 60_000)).slice(0, 20_000);
      } catch {
        try {
          const { res } = await safeFetch(`http://${domain}`, { headers: { "User-Agent": "ReconX/1.0" } }, { timeoutMs: 8000, maxRedirects: 2 });
          htmlSnippet = (await readBodyCapped(res, 60_000)).slice(0, 20_000);
        } catch {
          htmlSnippet = null;
        }
      }
    } else collectionErrors.push(`Tech: ${(techRes.reason as Error)?.message}`);
    if (ctRes.status === "fulfilled") subdomains = { count: ctRes.value.count, subdomains: ctRes.value.subdomains.slice(0, 500) };
    else collectionErrors.push(`Subdomains: ${(ctRes.reason as Error)?.message}`);
  }

  const emails = (supplied?.emails as { count?: number }) ?? null;

  const result = analyzeExposure({ target: domain, dns, ssl, tech, subdomains, emails, htmlSnippet });
  const durationMs = Date.now() - started;
  const saved = await saveScan({
      username: userFromReq(req),
    target: domain,
    scanType: "exposure",
    status: "completed",
    result: { ...result, collectionErrors, signals: { hasDns: !!dns, hasSsl: !!ssl, hasTech: !!tech, subdomains: subdomains?.count ?? 0 } },
    summary: { riskScore: result.riskScore, riskLevel: result.riskLevel, counts: result.counts },
    findingsCount: result.findings.filter((f) => f.severity !== "Informational").length,
    subdomainsCount: subdomains?.count ?? 0,
    domainsCount: 1,
    durationMs,
  }).catch(() => null);

  return NextResponse.json({ ok: true, data: result, scanId: saved?.id ?? null, durationMs, warnings: collectionErrors }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
}
