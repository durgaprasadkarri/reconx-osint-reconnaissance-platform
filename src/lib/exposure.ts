export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";

export interface ExposureFinding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  evidence: string;
  explanation: string;
  remediation: string;
}

export interface ExposureInput {
  target: string;
  dns?: { records: Record<string, string[]> } | null;
  ssl?: {
    status?: string;
    protocol?: string | null;
    authorized?: boolean;
    authorizationError?: string | null;
    cert?: { validTo?: string | null; daysUntilExpiry?: number | null; issuerCN?: string | null; subjectCN?: string | null } | null;
    warnings?: string[];
  } | null;
  tech?: {
    httpsAvailable?: boolean;
    server?: string | null;
    poweredBy?: string | null;
    generator?: string | null;
    securityHeaders?: Array<{ header: string; present: boolean; value: string | null }>;
    finalUrl?: string;
  } | null;
  subdomains?: { count?: number; subdomains?: string[] } | null;
  emails?: { count?: number } | null;
  phones?: { count?: number } | null;
  htmlSnippet?: string | null;
}

function fid(n: number): string {
  return `RX-${String(n).padStart(3, "0")}`;
}

export function analyzeExposure(input: ExposureInput): {
  target: string;
  findings: ExposureFinding[];
  counts: Record<Severity, number>;
  riskScore: number;
  riskLevel: string;
  recommendations: string[];
  analyzedAt: string;
} {
  const findings: ExposureFinding[] = [];
  let n = 1;

  // --- Security headers ---
  const secHeaders = input.tech?.securityHeaders ?? [];
  const headerMap = new Map(secHeaders.map((h) => [h.header.toLowerCase(), h]));
  const missing = (name: string) => {
    const h = headerMap.get(name);
    return !h || !h.present;
  };

  if (secHeaders.length > 0) {
    if (missing("strict-transport-security")) {
      findings.push({
        id: fid(n++),
        title: "Missing HTTP Strict Transport Security (HSTS)",
        severity: "High",
        category: "Security Headers",
        evidence: "Response did not include a Strict-Transport-Security header.",
        explanation:
          "Without HSTS, browsers may initially contact the site over plain HTTP and can be downgraded by network attackers (SSL-stripping). This increases exposure to credential and session theft on hostile networks. This is a hardening gap, not proof of exploitability.",
        remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses (and consider preload after validating subdomain HTTPS).",
      });
    }
    if (missing("content-security-policy")) {
      findings.push({
        id: fid(n++),
        title: "Missing Content Security Policy (CSP)",
        severity: "Medium",
        category: "Security Headers",
        evidence: "No Content-Security-Policy header observed.",
        explanation:
          "CSP constrains where scripts, frames, and other resources may load from, reducing the blast radius of cross-site scripting (XSS). Its absence does not mean XSS exists, but removes a valuable defense-in-depth layer.",
        remediation: "Deploy a restrictive CSP (e.g., `default-src 'self'`) and iterate with report-only mode before enforcing.",
      });
    }
    if (missing("x-frame-options") && !hasFrameAncestors(headerMap.get("content-security-policy")?.value ?? null)) {
      findings.push({
        id: fid(n++),
        title: "Missing clickjacking protection",
        severity: "Medium",
        category: "Security Headers",
        evidence: "Neither X-Frame-Options nor CSP frame-ancestors was observed.",
        explanation:
          "Without framing controls, the site may be embeddable in attacker pages (clickjacking/UI-redress risk). Impact depends on whether sensitive actions can be framed; verification requires manual testing.",
        remediation: "Set `X-Frame-Options: DENY` (or SAMEORIGIN) and/or `Content-Security-Policy: frame-ancestors 'none'`.",
      });
    }
    if (missing("x-content-type-options")) {
      findings.push({
        id: fid(n++),
        title: "Missing X-Content-Type-Options",
        severity: "Low",
        category: "Security Headers",
        evidence: "No X-Content-Type-Options header observed.",
        explanation:
          "Without `nosniff`, browsers may MIME-sniff responses, which can turn benign file hosting into script execution in legacy scenarios.",
        remediation: "Send `X-Content-Type-Options: nosniff` on all responses.",
      });
    }
    if (missing("referrer-policy")) {
      findings.push({
        id: fid(n++),
        title: "Missing Referrer-Policy",
        severity: "Low",
        category: "Security Headers",
        evidence: "No Referrer-Policy header observed.",
        explanation:
          "The default referrer behavior may leak full URLs (including query strings with tokens) to third-party sites. Severity depends on URL sensitivity.",
        remediation: "Send `Referrer-Policy: strict-origin-when-cross-origin` or stricter.",
      });
    }
    if (missing("permissions-policy")) {
      findings.push({
        id: fid(n++),
        title: "Missing Permissions-Policy",
        severity: "Informational",
        category: "Security Headers",
        evidence: "No Permissions-Policy header observed.",
        explanation:
          "Permissions-Policy lets sites disable powerful browser features (camera, geolocation, etc.). Its absence is a hardening opportunity rather than a vulnerability.",
        remediation: "Send a minimal `Permissions-Policy` disabling unneeded features.",
      });
    }
  }

  // --- Info disclosure ---
  const server = input.tech?.server ?? null;
  if (server && /\d+\.\d+/.test(server)) {
    findings.push({
      id: fid(n++),
      title: "Server header discloses version details",
      severity: "Low",
      category: "Information Disclosure",
      evidence: `Server: ${server}`,
      explanation:
        "Version disclosure helps attackers fingerprint the stack and prioritize known-issue research. It is not itself an exploitable vulnerability, but it enlarges the attacker's knowledge.",
      remediation: "Minimize the Server header (e.g., `server_tokens off;` in Nginx, `ServerTokens Prod` in Apache) and keep the software patched.",
    });
  }
  const powered = input.tech?.poweredBy ?? null;
  if (powered) {
    findings.push({
      id: fid(n++),
      title: "X-Powered-By header reveals stack details",
      severity: "Low",
      category: "Information Disclosure",
      evidence: `X-Powered-By: ${powered}`,
      explanation:
        "Framework/runtime disclosure aids targeted reconnaissance. Removing it is defense-in-depth; patching remains the primary control.",
      remediation: "Remove or strip the X-Powered-By header at the framework or reverse-proxy layer.",
    });
  }
  const generator = input.tech?.generator ?? null;
  if (generator) {
    findings.push({
      id: fid(n++),
      title: "Generator meta tag reveals CMS/framework version",
      severity: "Informational",
      category: "Information Disclosure",
      evidence: `meta generator="${generator}"`,
      explanation:
        "Public generator tags confirm the CMS and sometimes its version, simplifying attacker research. Verify patch level separately; do not assume exploitability.",
      remediation: "Remove version-revealing generator tags where possible and maintain an update cadence.",
    });
  }

  // --- HTTPS ---
  if (input.tech && input.tech.httpsAvailable === false) {
    findings.push({
      id: fid(n++),
      title: "HTTPS unavailable or not working",
      severity: "High",
      category: "Transport Security",
      evidence: `HTTPS probe failed; final URL: ${input.tech.finalUrl ?? "unknown"}`,
      explanation:
        "Traffic without HTTPS is readable and modifiable by network intermediaries. Login forms, cookies, and API calls are at risk of interception. Confirm scope manually before declaring impact.",
      remediation: "Deploy a valid TLS certificate, redirect HTTP to HTTPS, and enable HSTS.",
    });
  }

  // --- SSL ---
  const ssl = input.ssl;
  if (ssl) {
    if (ssl.status === "expired") {
      findings.push({
        id: fid(n++),
        title: "TLS certificate is expired",
        severity: "Critical",
        category: "Certificate Health",
        evidence: `Valid until: ${ssl.cert?.validTo ?? "unknown"}`,
        explanation:
          "Expired certificates break trust: browsers warn users and some clients refuse to connect, pushing users toward insecure workarounds. Expiry is a factual misconfiguration; exploitability of any follow-on attack still requires verification.",
        remediation: "Renew the certificate immediately, automate renewal, and monitor expiry with alerting (<30 days).",
      });
    } else if (ssl.status === "expiring_soon") {
      const days = ssl.cert?.daysUntilExpiry;
      findings.push({
        id: fid(n++),
        title: "TLS certificate expiring soon",
        severity: (days !== null && days !== undefined && days <= 14 ? "High" : "Medium") as Severity,
        category: "Certificate Health",
        evidence: `Valid until: ${ssl.cert?.validTo ?? "unknown"} (${days ?? "?"} days remaining)`,
        explanation:
          "Certificates approaching expiry risk an outage and trust warnings if renewal fails. This is an operational risk finding.",
        remediation: "Renew now, verify the full chain deploys correctly, and add expiry monitoring.",
      });
    } else if (ssl.status === "not_yet_valid") {
      findings.push({
        id: fid(n++),
        title: "TLS certificate not yet valid",
        severity: "High",
        category: "Certificate Health",
        evidence: `Certificate validity window has not started (valid until ${ssl.cert?.validTo ?? "?"})`,
        explanation:
          "Clients will reject a not-yet-valid certificate. This usually indicates clock skew or a premature deployment.",
        remediation: "Check server/client clocks and deploy the correct certificate.",
      });
    }
    if (ssl.authorized === false && ssl.authorizationError) {
      findings.push({
        id: fid(n++),
        title: "TLS chain trust issue",
        severity: "High",
        category: "Certificate Health",
        evidence: ssl.authorizationError,
        explanation:
          "The certificate chain did not validate (possible causes: self-signed, missing intermediate, wrong hostname, or private CA). Users see warnings; impact confirmation needs manual review of the deployment.",
        remediation: "Install the full chain (leaf + intermediates) matching the served hostname from a public CA, or distribute the private CA where appropriate.",
      });
    }
    if (ssl.protocol && ["TLSv1", "TLSv1.1", "SSLv3", "TLSv1 "].includes(ssl.protocol)) {
      findings.push({
        id: fid(n++),
        title: `Weak TLS protocol negotiated (${ssl.protocol})`,
        severity: "High",
        category: "Transport Security",
        evidence: `Negotiated protocol: ${ssl.protocol}`,
        explanation:
          "Legacy TLS versions have known weaknesses. Negotiation of a weak protocol suggests the server still permits it; actual exploitability depends on client behavior and cipher selection.",
        remediation: "Disable TLS 1.0/1.1 (and SSL); require TLS 1.2+ with strong cipher suites.",
      });
    }
  }

  // --- DNS ---
  const dnsRecords = input.dns?.records ?? {};
  if (dnsRecords && Object.keys(dnsRecords).length > 0) {
    const txt = (dnsRecords["TXT"] ?? []).join(" ");
    if (!/v=spf1/i.test(txt)) {
      findings.push({
        id: fid(n++),
        title: "No SPF record observed",
        severity: "Medium",
        category: "DNS / Email Security",
        evidence: `TXT records: ${(dnsRecords["TXT"] ?? []).slice(0, 3).join(" | ") || "(none)"}`,
        explanation:
          "Without SPF, receivers cannot easily distinguish authorized senders, which may aid email spoofing using the domain. Confirm mail-sending posture before rating business impact.",
        remediation: "Publish an SPF record (e.g., `v=spf1 ... -all`) covering all legitimate senders.",
      });
    }
    const dmarc = (dnsRecords["DMARC"] ?? []).join(" ");
    if (!/v=DMARC1/i.test(dmarc)) {
      findings.push({
        id: fid(n++),
        title: "No DMARC record observed",
        severity: "Medium",
        category: "DNS / Email Security",
        evidence: dmarc ? `DMARC TXT: ${dmarc.slice(0, 200)}` : "No _dmarc TXT record returned.",
        explanation:
          "DMARC tells receivers how to handle SPF/DKIM failures and enables aggregate reporting. Its absence weakens anti-spoofing controls; it does not prove spoofing is occurring.",
        remediation: "Publish `_dmarc` TXT starting at `p=none` with reporting, then progress to quarantine/reject.",
      });
    }
    const ns = dnsRecords["NS"] ?? [];
    if (ns.length === 1) {
      findings.push({
        id: fid(n++),
        title: "Single nameserver (no DNS redundancy)",
        severity: "Low",
        category: "DNS Configuration",
        evidence: `NS: ${ns[0]}`,
        explanation:
          "A single authoritative nameserver is a single point of failure for availability. This is an operational resilience note.",
        remediation: "Use at least two geographically diverse authoritative nameservers.",
      });
    }
    if (ns.length === 0 && (dnsRecords["A"] ?? []).length > 0) {
      findings.push({
        id: fid(n++),
        title: "Nameserver records unavailable via DoH",
        severity: "Informational",
        category: "DNS Configuration",
        evidence: "A records resolved but NS query returned no data.",
        explanation:
          "NS data may be filtered or unavailable from the queried resolvers. Re-check with authoritative queries before drawing conclusions.",
        remediation: "Verify NS delegation with authoritative DNS tooling and ensure it matches registrar data.",
      });
    }
    // CAA
    const caa = dnsRecords["CAA"] ?? [];
    if (caa.length === 0) {
      findings.push({
        id: fid(n++),
        title: "No CAA records (certificate issuance control)",
        severity: "Informational",
        category: "DNS Configuration",
        evidence: "No CAA records returned.",
        explanation:
          "CAA records constrain which CAs may issue certificates for the domain. Absence is a hardening gap, not evidence of mis-issuance.",
        remediation: "Publish CAA records listing only approved CAs (e.g., `0 issue \"letsencrypt.org\"`).",
      });
    }
  }

  // --- Dev indicators / snippets ---
  const snippet = (input.htmlSnippet ?? "").toLowerCase();
  const devHits: string[] = [];
  for (const needle of ["localhost", "127.0.0.1", "staging.", "dev.", ".env", "phpinfo", "debug=true", "console.log", "source map", ".git/"]) {
    if (snippet.includes(needle)) devHits.push(needle);
  }
  if (devHits.length > 0) {
    findings.push({
      id: fid(n++),
      title: "Public page contains development/debug indicators",
      severity: "Medium",
      category: "Information Disclosure",
      evidence: `Indicators observed in public HTML: ${devHits.join(", ")}`,
      explanation:
        "Development strings in production pages can hint at debug modes, internal hosts, or leftover artifacts. They warrant manual review; they are not confirmed vulnerabilities on their own.",
      remediation: "Remove debug output, internal hostnames, and dev artifacts from production builds; strip source maps from public assets.",
    });
  }

  // --- Attack surface notes ---
  const subCount = input.subdomains?.count ?? 0;
  if (subCount >= 100) {
    findings.push({
      id: fid(n++),
      title: "Large publicly visible subdomain footprint",
      severity: "Informational",
      category: "Attack Surface",
      evidence: `${subCount} subdomains observed via Certificate Transparency.`,
      explanation:
        "A large footprint is not a vulnerability by itself, but each name is a potential entry point (forgotten staging, dev, or third-party integrations). Prioritize inventory and ownership review.",
      remediation: "Maintain a subdomain inventory, decommission unknown names, and monitor CT logs for new issuances.",
    });
  } else if (subCount >= 20) {
    findings.push({
      id: fid(n++),
      title: "Moderate public subdomain footprint",
      severity: "Informational",
      category: "Attack Surface",
      evidence: `${subCount} subdomains observed via Certificate Transparency.`,
      explanation:
        "Each public name expands review scope. Verify ownership and necessity of each record.",
      remediation: "Review CT-discovered names quarterly and remove stale DNS entries.",
    });
  }
  const emailCount = input.emails?.count ?? 0;
  if (emailCount >= 10) {
    findings.push({
      id: fid(n++),
      title: "Multiple email addresses publicly exposed",
      severity: "Low",
      category: "Attack Surface",
      evidence: `${emailCount} email addresses harvested from public pages.`,
      explanation:
        "Public emails enable targeted phishing and social engineering. Exposure is often intentional (contact pages); risk depends on role sensitivity and security awareness.",
      remediation: "Minimize published addresses, use role aliases and contact forms, and train staff on phishing.",
    });
  } else if (emailCount >= 1) {
    findings.push({
      id: fid(n++),
      title: "Email addresses publicly discoverable",
      severity: "Informational",
      category: "Attack Surface",
      evidence: `${emailCount} email address(es) found on public pages.`,
      explanation:
        "Public contact emails are normal, but each address can receive phishing. No mailbox access was attempted or is implied.",
      remediation: "Prefer contact forms for sensitive teams and publish SPF/DKIM/DMARC to harden the domain against spoofing.",
    });
  }

  const phoneCount = input.phones?.count ?? 0;
  if (phoneCount >= 3) {
    findings.push({
      id: fid(n++),
      title: "Multiple direct-dial phone numbers publicly exposed",
      severity: "Low",
      category: "Attack Surface",
      evidence: `${phoneCount} phone numbers published on the target's own public pages.`,
      explanation:
        "Published direct-dial numbers widen the social-engineering (vishing) surface and can be impersonated by attackers posing as support staff. Numbers that are later abandoned may be recycled and re-registered by third parties, which can silently transfer caller trust. This is an exposure observation — no subscriber identity lookup was performed and no exploitation is implied.",
      remediation: "Review published numbers periodically, prefer role-based lines and contact forms for sensitive teams, verify each number is still owned by the organization, and include voice-channel impersonation in staff awareness training.",
    });
  } else if (phoneCount >= 1) {
    findings.push({
      id: fid(n++),
      title: "Phone numbers publicly discoverable",
      severity: "Informational",
      category: "Attack Surface",
      evidence: `${phoneCount} phone number(s) found on public pages.`,
      explanation:
        "Publishing contact numbers is normal, but each one can receive vishing attempts. Metadata (country, number type, offline geocoding) was derived locally; no subscriber identity lookup was performed.",
      remediation: "Keep only numbers the organization actively owns and monitors, and train staff to verify callback requests through a second channel.",
    });
  }

  // --- Wildcard / risky names ---
  const subs = input.subdomains?.subdomains ?? [];
  const risky = subs.filter((s) =>
    /^(dev|staging|test|qa|admin|vpn|mail|webmail|ftp|cpanel|jenkins|jira|gitlab|grafana|kibana|api-dev|beta)[.-]/i.test(s) ||
    s.includes("staging") || s.includes("-dev") || s.includes("test")
  );
  if (risky.length > 0) {
    findings.push({
      id: fid(n++),
      title: "Potentially sensitive subdomain names publicly visible",
      severity: "Low",
      category: "Attack Surface",
      evidence: risky.slice(0, 8).join(", ") + (risky.length > 8 ? ` (+${risky.length - 8} more)` : ""),
      explanation:
        "Names suggesting admin, staging, or internal tooling attract attacker attention. The names alone do not prove the services are exposed or vulnerable; each requires authorized follow-up.",
      remediation: "Verify each sensitive-looking name: restrict access, require authentication/MFA, and remove unneeded records.",
    });
  }

  if (findings.length === 0) {
    findings.push({
      id: fid(n++),
      title: "No material exposure indicators from available signals",
      severity: "Informational",
      category: "Summary",
      evidence: "All checked signals returned without triggering any rule.",
      explanation:
        "Based solely on the collected public signals, no hardening gaps were identified. This is a point-in-time, non-intrusive view — not a vulnerability assessment or penetration test.",
      remediation: "Re-run reconnaissance periodically and complement with authenticated assessment for full coverage.",
    });
  }

  const counts: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  for (const f of findings) counts[f.severity] += 1;

  const riskScore = Math.min(100, counts.Critical * 25 + counts.High * 10 + counts.Medium * 4 + counts.Low * 1);
  const riskLevel = riskScore >= 50 ? "High" : riskScore >= 20 ? "Medium" : riskScore >= 5 ? "Low" : "Minimal";

  const recommendations = [...new Set(findings.map((f) => f.remediation))].slice(0, 12);

  return { target: input.target, findings, counts, riskScore, riskLevel, recommendations, analyzedAt: new Date().toISOString() };
}

function hasFrameAncestors(csp: string | null): boolean {
  if (!csp) return false;
  return /frame-ancestors/i.test(csp);
}
