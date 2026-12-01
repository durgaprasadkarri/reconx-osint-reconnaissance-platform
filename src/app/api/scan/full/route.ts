import { NextRequest, NextResponse } from "next/server";
import { queryAllDns } from "@/lib/doh";
import { fetchRdapDomain } from "@/lib/rdap";
import { fetchCtSubdomains } from "@/lib/crtsh";
import { inspectTls } from "@/lib/ssl";
import { detectTechnologies } from "@/lib/tech";
import { searchPublicEmails } from "@/lib/email-harvest";
import { searchPublicPhones } from "@/lib/phone";
import { analyzeExposure } from "@/lib/exposure";
import { isValidDomain, normalizeDomain } from "@/lib/validate";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";
import { saveScan } from "@/lib/scan-store";
import { userFromReq } from "@/lib/user";
import { readBodyCapped, safeFetch } from "@/lib/fetch-timeout";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  const started = Date.now();
  const rl = rateLimit(req, { key: "fullscan", limit: 5, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Full scans are limited to 5/minute." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { target?: string; domain?: string };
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

  const [dnsRes, whoisRes, ctRes, sslRes, techRes, emailRes, phoneRes] = await Promise.allSettled([
    queryAllDns(domain),
    fetchRdapDomain(domain),
    fetchCtSubdomains(domain),
    inspectTls(domain, 443),
    detectTechnologies(domain),
    searchPublicEmails(domain),
    searchPublicPhones(domain),
  ]);

  const dns = dnsRes.status === "fulfilled" ? dnsRes.value : null;
  const whois = whoisRes.status === "fulfilled" ? whoisRes.value : null;
  const ct = ctRes.status === "fulfilled" ? ctRes.value : null;
  const ssl = sslRes.status === "fulfilled" ? sslRes.value : null;
  const tech = techRes.status === "fulfilled" ? techRes.value : null;
  const emails = emailRes.status === "fulfilled" ? emailRes.value : null;
  const phones = phoneRes.status === "fulfilled" ? phoneRes.value : null;

  const errors: string[] = [];
  if (dnsRes.status === "rejected") errors.push(`DNS: ${(dnsRes.reason as Error)?.message}`);
  if (whoisRes.status === "rejected") errors.push(`WHOIS: ${(whoisRes.reason as Error)?.message}`);
  if (ctRes.status === "rejected") errors.push(`Subdomains: ${(ctRes.reason as Error)?.message}`);
  if (sslRes.status === "rejected") errors.push(`SSL: ${(sslRes.reason as Error)?.message}`);
  if (techRes.status === "rejected") errors.push(`Tech: ${(techRes.reason as Error)?.message}`);
  if (emailRes.status === "rejected") errors.push(`Email: ${(emailRes.reason as Error)?.message}`);
  if (phoneRes.status === "rejected") errors.push(`Phone: ${(phoneRes.reason as Error)?.message}`);

  let htmlSnippet: string | null = null;
  if (tech) {
    try {
      const { res } = await safeFetch(tech.finalUrl, { headers: { "User-Agent": "ReconX/1.0" } }, { timeoutMs: 8000, maxRedirects: 1 });
      htmlSnippet = (await readBodyCapped(res, 40_000)).slice(0, 20_000);
    } catch {
      htmlSnippet = null;
    }
  }

  const exposure = analyzeExposure({
    target: domain,
    dns: dns ? { records: dns.records } : null,
    ssl: ssl ? { status: ssl.status, protocol: ssl.protocol, authorized: ssl.authorized, authorizationError: ssl.authorizationError, cert: ssl.cert ? { validTo: ssl.cert.validTo, daysUntilExpiry: ssl.cert.daysUntilExpiry, issuerCN: ssl.cert.issuerCN, subjectCN: ssl.cert.subjectCN } : null, warnings: ssl.warnings } : null,
    tech: tech ? { httpsAvailable: tech.httpsAvailable, server: tech.server, poweredBy: tech.poweredBy, generator: tech.generator, securityHeaders: tech.securityHeaders, finalUrl: tech.finalUrl } : null,
    subdomains: ct ? { count: ct.count, subdomains: ct.subdomains.slice(0, 500) } : null,
    emails: emails ? { count: emails.count } : null,
    phones: phones ? { count: phones.count } : null,
    htmlSnippet,
  });

  const ips = [...(dns?.records.A ?? []), ...(dns?.records.AAAA ?? [])];
  const data = {
    target: domain,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    domain: dns || whois ? { dns, whois, ips } : null,
    subdomains: ct,
    emails,
    phones,
    ssl,
    tech,
    exposure,
    errors,
  };

  const durationMs = Date.now() - started;
  const saved = await saveScan({
      username: userFromReq(req),
    target: domain,
    scanType: "full",
    status: errors.length >= 4 ? "partial" : "completed",
    result: data,
    summary: {
      ips: ips.length,
      subdomains: ct?.count ?? 0,
      emails: emails?.count ?? 0,
      phones: phones?.count ?? 0,
      riskScore: exposure.riskScore,
      riskLevel: exposure.riskLevel,
    },
    findingsCount: exposure.findings.filter((f) => f.severity !== "Informational").length,
    subdomainsCount: ct?.count ?? 0,
    ipsCount: ips.length,
    emailsCount: emails?.count ?? 0,
    phonesCount: phones?.count ?? 0,
    domainsCount: 1,
    durationMs,
  }).catch(() => null);

  return NextResponse.json({ ok: true, data, scanId: saved?.id ?? null, durationMs, warnings: errors }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
}
