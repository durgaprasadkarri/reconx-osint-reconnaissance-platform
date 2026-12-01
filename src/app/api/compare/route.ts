import { NextRequest, NextResponse } from "next/server";
import { getScanById } from "@/lib/scan-store";
import { rateLimit, rateLimitHeaders } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

type Rec = Record<string, unknown>;

function str(v: unknown): string {
  return v === null || v === undefined ? "" : String(v);
}

/** Normalizes any stored scan result into comparable slices, regardless of module shape. */
function normalize(result: unknown): {
  subdomains: string[];
  ips: string[];
  dns: Rec;
  headers: Rec;
  missingHeaders: string[];
  emails: string[];
  cert: { subjectCN: string; issuerCN: string; validTo: string; daysUntilExpiry: number | null };
  findings: Array<{ id: string; title: string; severity: string }>;
  openPorts: number[];
  technologies: string[];
} {
  const r = (result ?? {}) as Rec;
  const pick = (...keys: string[]): Rec => {
    for (const k of keys) {
      const v = r[k];
      if (v && typeof v === "object") return v as Rec;
    }
    return {};
  };

  const domain = pick("domain");
  const sub = pick("subdomains");
  const tech = pick("tech");
  const ssl = pick("ssl");
  const emailsObj = pick("emails");
  const exposure = pick("exposure");

  const subList = Array.isArray(sub["subdomains"]) ? (sub["subdomains"] as string[]) : Array.isArray(r["subdomains"]) ? (r["subdomains"] as string[]) : [];

  const ipsRaw = Array.isArray(domain["ips"]) ? (domain["ips"] as string[]) : Array.isArray(r["ips"]) ? (r["ips"] as string[]) : [];

  const dnsSrc = (domain["dns"] && typeof domain["dns"] === "object" ? domain["dns"] : r["records"] && typeof r["records"] === "object" ? r["records"] : {}) as Rec;
  const dnsOut: Rec = {};
  for (const [k, v] of Object.entries(dnsSrc)) {
    dnsOut[k] = Array.isArray(v) ? (v as unknown[]).map(str).sort().join(" | ") : str(v);
  }

  const headersSrc = (tech["headers"] && typeof tech["headers"] === "object" ? tech["headers"] : r["headers"] && typeof r["headers"] === "object" ? r["headers"] : {}) as Rec;
  const headersOut: Rec = {};
  for (const [k, v] of Object.entries(headersSrc)) headersOut[k] = str(v);

  const secHeaders = Array.isArray(tech["securityHeaders"]) ? (tech["securityHeaders"] as Array<Rec>) : Array.isArray(r["securityHeaders"]) ? (r["securityHeaders"] as Array<Rec>) : [];
  const missingHeaders = secHeaders.filter((h) => h && h["present"] === false).map((h) => str(h["header"])).sort();

  const emailList = Array.isArray(emailsObj["emails"]) ? (emailsObj["emails"] as Array<Rec>).map((e) => str(e["email"])) : Array.isArray(r["emails"]) ? (r["emails"] as string[]).map(str) : [];

  const certObj = (ssl["cert"] && typeof ssl["cert"] === "object" ? ssl["cert"] : {}) as Rec;
  const cert = {
    subjectCN: str(certObj["subjectCN"]),
    issuerCN: str(certObj["issuerCN"]),
    validTo: str(certObj["validTo"]),
    daysUntilExpiry: typeof certObj["daysUntilExpiry"] === "number" ? (certObj["daysUntilExpiry"] as number) : null,
  };

  const findingsRaw = Array.isArray(exposure["findings"]) ? (exposure["findings"] as Array<Rec>) : Array.isArray(r["findings"]) ? (r["findings"] as Array<Rec>) : [];
  const findings = findingsRaw.map((f) => ({ id: str(f["id"]), title: str(f["title"]), severity: str(f["severity"]) }));

  const portResults = Array.isArray(r["results"]) ? (r["results"] as Array<Rec>) : [];
  const openPorts = portResults.filter((p) => str(p["status"]) === "open").map((p) => Number(p["port"])).filter((n) => Number.isFinite(n)).sort((a, b) => a - b);

  const technologies = [
    ...(Array.isArray(tech["frameworkIndicators"]) ? (tech["frameworkIndicators"] as string[]) : []),
    ...(Array.isArray(tech["cmsIndicators"]) ? (tech["cmsIndicators"] as string[]) : []),
    ...(Array.isArray(tech["jsLibraries"]) ? (tech["jsLibraries"] as string[]) : []),
  ].map(str).filter(Boolean).sort();

  return { subdomains: [...new Set(subList)].sort(), ips: [...new Set(ipsRaw)].sort(), dns: dnsOut, headers: headersOut, missingHeaders, emails: [...new Set(emailList)].sort(), cert, findings, openPorts, technologies };
}

function diffLists(a: string[], b: string[]): { added: string[]; removed: string[]; unchanged: number } {
  const sa = new Set(a);
  const sb = new Set(b);
  return {
    added: b.filter((x) => !sa.has(x)),
    removed: a.filter((x) => !sb.has(x)),
    unchanged: b.filter((x) => sa.has(x)).length,
  };
}

export async function POST(req: NextRequest) {
  const rl = rateLimit(req, { key: "compare", limit: 20, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json({ ok: false, error: "Rate limit exceeded." }, { status: 429, headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
  }
  let body: { aId?: number; bId?: number; a?: unknown; b?: unknown };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
  }

  type ScanOrNull = Awaited<ReturnType<typeof getScanById>> | null;
  let aRow: ScanOrNull = null;
  let bRow: ScanOrNull = null;
  if (typeof body.aId === "number") aRow = await getScanById(body.aId);
  if (typeof body.bId === "number") bRow = await getScanById(body.bId);

  if (typeof body.aId === "number" && !aRow) return NextResponse.json({ ok: false, error: `Scan #${body.aId} not found` }, { status: 404 });
  if (typeof body.bId === "number" && !bRow) return NextResponse.json({ ok: false, error: `Scan #${body.bId} not found` }, { status: 404 });
  if (!aRow && !body.a) return NextResponse.json({ ok: false, error: "Provide aId (or a raw result object)" }, { status: 400 });
  if (!bRow && !body.b) return NextResponse.json({ ok: false, error: "Provide bId (or b raw result object)" }, { status: 400 });

  const A = normalize(aRow ? aRow.result : body.a);
  const B = normalize(bRow ? bRow.result : body.b);

  const changedDns: Array<{ type: string; before: string; after: string }> = [];
  for (const key of new Set([...Object.keys(A.dns), ...Object.keys(B.dns)])) {
    const before = str(A.dns[key]);
    const after = str(B.dns[key]);
    if (before !== after) changedDns.push({ type: key, before, after });
  }

  const changedHeaders: Array<{ header: string; before: string; after: string }> = [];
  for (const key of new Set([...Object.keys(A.headers), ...Object.keys(B.headers)])) {
    const before = str(A.headers[key]);
    const after = str(B.headers[key]);
    if (before !== after) changedHeaders.push({ header: key, before: before.slice(0, 200), after: after.slice(0, 200) });
  }

  const findingsBefore = new Map(A.findings.map((f) => [f.title, f.severity]));
  const findingsAfter = new Map(B.findings.map((f) => [f.title, f.severity]));
  const findingsAdded = [...findingsAfter.entries()].filter(([t]) => !findingsBefore.has(t)).map(([title, severity]) => ({ title, severity }));
  const findingsResolved = [...findingsBefore.entries()].filter(([t]) => !findingsAfter.has(t)).map(([title, severity]) => ({ title, severity }));

  const data = {
    a: aRow ? { id: aRow.id, target: aRow.target, scanType: aRow.scanType, username: aRow.username, createdAt: (aRow.createdAt as unknown as Date)?.toISOString?.() ?? str(aRow.createdAt) } : { id: null, target: "provided result A", scanType: "-", username: "-", createdAt: "-" },
    b: bRow ? { id: bRow.id, target: bRow.target, scanType: bRow.scanType, username: bRow.username, createdAt: (bRow.createdAt as unknown as Date)?.toISOString?.() ?? str(bRow.createdAt) } : { id: null, target: "provided result B", scanType: "-", username: "-", createdAt: "-" },
    subdomains: diffLists(A.subdomains, B.subdomains),
    ips: diffLists(A.ips, B.ips),
    emails: diffLists(A.emails, B.emails),
    technologies: diffLists(A.technologies, B.technologies),
    openPorts: diffLists(A.openPorts.map(String), B.openPorts.map(String)),
    missingHeadersBefore: A.missingHeaders,
    missingHeadersAfter: B.missingHeaders,
    missingHeadersFixed: A.missingHeaders.filter((h) => !B.missingHeaders.includes(h)),
    missingHeadersNew: B.missingHeaders.filter((h) => !A.missingHeaders.includes(h)),
    changedDns,
    changedHeaders,
    findingsAdded,
    findingsResolved,
    cert: {
      subjectChanged: A.cert.subjectCN !== B.cert.subjectCN,
      issuerChanged: A.cert.issuerCN !== B.cert.issuerCN,
      expiryBefore: A.cert.validTo || null,
      expiryAfter: B.cert.validTo || null,
      daysDelta: A.cert.daysUntilExpiry !== null && B.cert.daysUntilExpiry !== null ? B.cert.daysUntilExpiry - A.cert.daysUntilExpiry : null,
    },
    totals: {
      subdomains: [A.subdomains.length, B.subdomains.length],
      ips: [A.ips.length, B.ips.length],
      emails: [A.emails.length, B.emails.length],
      findings: [A.findings.length, B.findings.length],
      openPorts: [A.openPorts.length, B.openPorts.length],
    },
    comparedAt: new Date().toISOString(),
  };

  const changeCount =
    data.subdomains.added.length + data.subdomains.removed.length + data.ips.added.length + data.ips.removed.length +
    data.changedDns.length + data.changedHeaders.length + data.findingsAdded.length + data.findingsResolved.length +
    data.missingHeadersFixed.length + data.missingHeadersNew.length;

  return NextResponse.json({ ok: true, data: { ...data, changeCount } }, { headers: rateLimitHeaders(rl.remaining, rl.resetInMs) });
}
