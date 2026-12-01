import dns from "node:dns/promises";
import ipaddr from "ipaddr.js";
import psl from "psl";
import validator from "validator";

export function normalizeDomain(input: string): string {
  let s = (input || "").trim().toLowerCase();
  s = s.replace(/^https?:\/\//i, "");
  s = s.replace(/^www\./i, "");
  // strip path, query, port
  s = s.split("/")[0] ?? "";
  s = s.split("?")[0] ?? "";
  s = s.split("#")[0] ?? "";
  // strip port if domain-like (not IPv6 bracket)
  if (!s.startsWith("[") && s.includes(":") && !s.includes("::")) {
    s = s.split(":")[0] ?? "";
  }
  s = s.replace(/\.+$/, "");
  return s.trim();
}

export function isValidDomain(domain: string): boolean {
  const d = normalizeDomain(domain);
  if (!d || d.length > 253) return false;
  if (validator.isIP(d)) return false;
  if (!validator.isFQDN(d, { require_tld: true, allow_underscores: false })) return false;
  const parsed = psl.parse(d) as unknown as { error?: unknown; domain?: string | null };
  if (parsed.error) return false;
  return Boolean(parsed.domain);
}

export function isValidIP(ip: string): boolean {
  try {
    return ipaddr.isValid(ip.trim());
  } catch {
    return false;
  }
}

export type IpKind = "ipv4" | "ipv6";

export function parseIP(ip: string): { addr: ipaddr.IPv4 | ipaddr.IPv6; kind: IpKind } | null {
  try {
    const trimmed = ip.trim();
    if (!ipaddr.isValid(trimmed)) return null;
    const addr = ipaddr.parse(trimmed);
    return { addr: addr as ipaddr.IPv4 | ipaddr.IPv6, kind: addr.kind() as IpKind };
  } catch {
    return null;
  }
}

const METADATA_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.google.com",
  "metadata.goog",
  "instance-data",
  "instance-data.compute.internal",
  "169.254.169.254",
  "100.100.100.200",
  "fd00:ec2::254",
]);

export function isMetadataHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (METADATA_HOSTNAMES.has(h)) return true;
  if (h.endsWith(".metadata.google.internal")) return true;
  if (h === "metadata" || h === "instance-data") return true;
  return false;
}

export function isBlockedMetadataIP(ip: string): boolean {
  try {
    const parsed = parseIP(ip);
    if (!parsed) return true;
    const { addr } = parsed;
    // Exact cloud metadata IPs
    if (ip === "169.254.169.254" || ip === "100.100.100.200") return true;
    if (addr.kind() === "ipv4") {
      const v4 = addr as ipaddr.IPv4;
      // 169.254.0.0/16 link-local (cloud metadata lives here)
      if (v4.range() === "linkLocal") return true;
      // 0.0.0.0/8
      const octets = v4.octets;
      if (octets[0] === 0) return true;
    } else {
      const v6 = addr as ipaddr.IPv6;
      // fe80::/10 link local
      if (v6.range() === "linkLocal") return true;
      const normalized = v6.toNormalizedString();
      if (normalized === "fd00:ec2:0000:0000:0000:0000:0000:0254") return true;
    }
    return false;
  } catch {
    return true;
  }
}

export function isPrivateOrLocalIP(ip: string): boolean {
  try {
    const parsed = parseIP(ip);
    if (!parsed) return false;
    const range = (parsed.addr as unknown as { range(): string }).range();
    return (
      range === "private" ||
      range === "loopback" ||
      range === "linkLocal" ||
      range === "uniqueLocal" ||
      range === "carrierGradeNat" ||
      ip === "::ffff:127.0.0.1"
    );
  } catch {
    return false;
  }
}

/** Resolve hostname to IPs (v4+v6) for validation. Returns unique IP strings. */
export async function resolveHostIPs(hostname: string): Promise<string[]> {
  const h = hostname.trim().toLowerCase();
  if (!h) return [];
  if (isValidIP(h)) return [h];
  const out = new Set<string>();
  try {
    const v4 = await dns.resolve4(h).catch(() => [] as string[]);
    v4.forEach((ip) => out.add(ip));
  } catch {
    /* ignore */
  }
  try {
    const v6 = await dns.resolve6(h).catch(() => [] as string[]);
    v6.forEach((ip) => out.add(ip));
  } catch {
    /* ignore */
  }
  // Fallback to lookup (hosts file etc.)
  if (out.size === 0) {
    try {
      const res = await dns.lookup(h, { all: true });
      res.forEach((r) => out.add(r.address));
    } catch {
      /* ignore */
    }
  }
  return [...out];
}

/** SSRF guard for outbound fetches: block metadata hostnames/IPs. Throws on block. */
export async function assertSafeOutboundHost(hostname: string): Promise<{ ips: string[] }> {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) throw new Error("Empty hostname");
  if (isMetadataHostname(h)) {
    throw new Error("Blocked: cloud metadata endpoint is not allowed");
  }
  const ips = await resolveHostIPs(h);
  // If DNS fails, let caller handle fetch error, but still block literal metadata IPs
  if (isValidIP(h) && isBlockedMetadataIP(h)) {
    throw new Error("Blocked: link-local / cloud metadata IP is not allowed");
  }
  for (const ip of ips) {
    if (isBlockedMetadataIP(ip)) {
      throw new Error(`Blocked: host resolves to restricted address (${ip})`);
    }
  }
  return { ips };
}

export function getAuthorizedLabTargets(): string[] {
  const raw = process.env.AUTHORIZED_SCAN_TARGETS || "";
  return raw
    .split(",")
    .map((s) => s.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);
}

/** Port-scan allowlist: localhost, private ranges, plus AUTHORIZED_SCAN_TARGETS. */
export async function validatePortScanTarget(
  target: string
): Promise<{ allowed: boolean; reason: string; resolvedIp?: string; ips: string[] }> {
  const t = target.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!t) return { allowed: false, reason: "Empty target", ips: [] };
  if (isMetadataHostname(t)) {
    return { allowed: false, reason: "Cloud metadata endpoints are never allowed", ips: [] };
  }
  const authorized = getAuthorizedLabTargets();
  if (authorized.includes(t)) {
    const ips = await resolveHostIPs(t).catch(() => [] as string[]);
    return { allowed: true, reason: "Explicitly authorized via AUTHORIZED_SCAN_TARGETS", resolvedIp: ips[0], ips };
  }

  // Literal IP fast-path
  if (isValidIP(t)) {
    if (isBlockedMetadataIP(t)) {
      return { allowed: false, reason: "Link-local / metadata IPs are blocked", ips: [t] };
    }
    const parsed = parseIP(t);
    const range = parsed ? (parsed.addr as unknown as { range(): string }).range() : "unknown";
    if (range === "loopback" || range === "private" || range === "uniqueLocal") {
      return { allowed: true, reason: `Allowed lab address (${range})`, resolvedIp: t, ips: [t] };
    }
    // Also allow 127.0.0.0/8 explicitly (ipaddr reports loopback for 127.x)
    return {
      allowed: false,
      reason: `Port scanning is restricted to localhost, private lab ranges (10/8, 172.16/12, 192.168/16, fc00::/7) and AUTHORIZED_SCAN_TARGETS. Refused public target ${t}.`,
      ips: [t],
    };
  }

  // Hostname: must be localhost or resolve to private/loopback
  if (t === "localhost") {
    return { allowed: true, reason: "Allowed: localhost lab target", resolvedIp: "127.0.0.1", ips: ["127.0.0.1"] };
  }
  if (t.endsWith(".local") || t.endsWith(".lan") || t.endsWith(".lab") || t.endsWith(".internal")) {
    const ips = await resolveHostIPs(t).catch(() => [] as string[]);
    // Lab-like names: allow only if they resolve to private/loopback
    if (ips.length === 0) {
      return { allowed: false, reason: `Cannot resolve lab hostname ${t}`, ips: [] };
    }
    const allPrivate = ips.every((ip) => isPrivateOrLocalIP(ip) && !isBlockedMetadataIP(ip));
    if (!allPrivate) {
      return { allowed: false, reason: `Lab hostname ${t} resolves to non-private address (${ips.join(",")}); refused`, ips };
    }
    return { allowed: true, reason: "Allowed: private lab hostname", resolvedIp: ips[0], ips };
  }

  const ips = await resolveHostIPs(t).catch(() => [] as string[]);
  if (ips.length === 0) {
    return { allowed: false, reason: `Cannot resolve target ${t}`, ips: [] };
  }
  for (const ip of ips) {
    if (isBlockedMetadataIP(ip)) {
      return { allowed: false, reason: `Target resolves to restricted metadata address (${ip})`, ips };
    }
  }
  const allPrivate = ips.every((ip) => isPrivateOrLocalIP(ip));
  if (allPrivate) {
    return { allowed: true, reason: "Allowed: resolves to private lab address", resolvedIp: ips[0], ips };
  }
  return {
    allowed: false,
    reason: `Port scanning of public hosts is disabled. ${t} resolves to ${ips.join(", ")}. Only localhost, private lab ranges and AUTHORIZED_SCAN_TARGETS are permitted.`,
    ips,
  };
}

export function validatePortList(input: unknown, maxPorts = 100): { ports: number[]; error?: string } {
  let arr: unknown[] = [];
  if (typeof input === "string") {
    // "80,443,8000-8010"
    const parts = input.split(",").map((s) => s.trim()).filter(Boolean);
    const expanded: number[] = [];
    for (const p of parts) {
      if (p.includes("-")) {
        const [a, b] = p.split("-").map((x) => parseInt(x.trim(), 10));
        if (!Number.isInteger(a) || !Number.isInteger(b)) return { ports: [], error: `Invalid port range: ${p}` };
        if (a < 1 || b > 65535 || a > b) return { ports: [], error: `Invalid port range: ${p}` };
        if (b - a > 200) return { ports: [], error: `Port range too large (max span 200): ${p}` };
        for (let i = a; i <= b; i++) expanded.push(i);
      } else {
        const n = parseInt(p, 10);
        if (!Number.isInteger(n)) return { ports: [], error: `Invalid port: ${p}` };
        expanded.push(n);
      }
    }
    arr = expanded;
  } else if (Array.isArray(input)) {
    arr = input;
  } else {
    return { ports: [], error: "Ports must be an array or comma-separated string" };
  }
  const ports = [...new Set(arr.map((n) => (typeof n === "string" ? parseInt(n, 10) : (n as number))))].filter(
    (n) => Number.isInteger(n) && n >= 1 && n <= 65535
  );
  if (ports.length !== [...new Set(arr)].length && typeof input !== "string") {
    // had invalid entries
  }
  if (ports.length === 0) return { ports: [], error: "No valid ports (1-65535)" };
  if (ports.length > maxPorts) return { ports: [], error: `Too many ports (max ${maxPorts})` };
  return { ports: ports.sort((a, b) => a - b) };
}
