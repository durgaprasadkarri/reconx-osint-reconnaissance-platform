import { fetchWithTimeout } from "./fetch-timeout";

const UA = "ReconX/1.0 (defensive OSINT; contact: security@localhost)";

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapEntity {
  handle?: string;
  roles?: string[];
  vcardArray?: [string, Array<[string, Record<string, string>, string, string]>];
  publicIds?: Array<{ type?: string; identifier?: string }>;
}

interface RdapDomain {
  objectClassName?: string;
  handle?: string;
  ldhName?: string;
  status?: string[];
  events?: RdapEvent[];
  entities?: RdapEntity[];
  nameservers?: Array<{ ldhName?: string }>;
  secureDNS?: { delegationSigned?: boolean };
  notices?: Array<{ title?: string; description?: string[] }>;
}

function pickEvent(events: RdapEvent[] | undefined, action: string): string | null {
  if (!events) return null;
  const e = events.find((x) => x.eventAction?.toLowerCase() === action.toLowerCase());
  return e?.eventDate ?? null;
}

function extractRegistrar(entities: RdapEntity[] | undefined): string | null {
  if (!entities) return null;
  const reg = entities.find((e) => e.roles?.includes("registrar"));
  if (!reg) {
    // fallback: first entity with vcard fn
    const first = entities[0];
    return vcardFn(first) ?? first?.handle ?? null;
  }
  return vcardFn(reg) ?? reg.handle ?? "Registrar (handle withheld)";
}

function vcardFn(entity: RdapEntity | undefined): string | null {
  try {
    const arr = entity?.vcardArray?.[1] ?? [];
    const fn = arr.find((r) => r[0] === "fn");
    return fn?.[3] ?? null;
  } catch {
    return null;
  }
}

export interface DomainWhoisResult {
  domain: string;
  registrar: string | null;
  creationDate: string | null;
  expirationDate: string | null;
  updatedDate: string | null;
  status: string[];
  nameservers: string[];
  dnssec: boolean | null;
  source: string;
  rawAvailable: boolean;
}

export async function fetchRdapDomain(domain: string): Promise<DomainWhoisResult> {
  const d = domain.trim().toLowerCase();
  const endpoints = [
    `https://rdap.org/domain/${encodeURIComponent(d)}`,
    `https://lookup.icann.org/rdap/domain/${encodeURIComponent(d)}`,
  ];
  // Verisign for com/net
  if (d.endsWith(".com") || d.endsWith(".net")) {
    endpoints.splice(1, 0, `https://rdap.verisign.com/com/v1/domain/${encodeURIComponent(d)}`);
  }
  let lastErr = "";
  for (const url of endpoints) {
    try {
      const res = await fetchWithTimeout(url, { headers: { Accept: "application/rdap+json", "User-Agent": UA } }, 15000);
      if (res.status === 404) {
        lastErr = `RDAP 404 (domain may be unregistered or RDAP unsupported): ${url}`;
        continue;
      }
      if (!res.ok) {
        lastErr = `RDAP HTTP ${res.status} from ${url}`;
        continue;
      }
      const json = (await res.json()) as RdapDomain;
      return {
        domain: json.ldhName ?? d,
        registrar: extractRegistrar(json.entities),
        creationDate: pickEvent(json.events, "registration"),
        expirationDate: pickEvent(json.events, "expiration"),
        updatedDate: pickEvent(json.events, "last update"),
        status: json.status ?? [],
        nameservers: (json.nameservers ?? []).map((n) => n.ldhName ?? "").filter(Boolean),
        dnssec: json.secureDNS?.delegationSigned ?? null,
        source: url,
        rawAvailable: true,
      };
    } catch (e) {
      lastErr = `${url}: ${(e as Error).message}`;
    }
  }
  throw new Error(`RDAP lookup failed for ${d}. ${lastErr}`);
}

export interface IpRdapResult {
  ip: string;
  name: string | null;
  type: string | null;
  country: string | null;
  startAddress: string | null;
  endAddress: string | null;
  handle: string | null;
  entities: Array<{ handle?: string; roles?: string[]; name?: string }>;
  status: string[];
  source: string;
}

export async function fetchRdapIp(ip: string): Promise<IpRdapResult> {
  const endpoints = [
    `https://rdap.org/ip/${encodeURIComponent(ip)}`,
    `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`,
    `https://rdap.db.ripe.net/ip/${encodeURIComponent(ip)}`,
  ];
  let lastErr = "";
  for (const url of endpoints) {
    try {
      const res = await fetchWithTimeout(url, { headers: { Accept: "application/rdap+json", "User-Agent": UA } }, 15000);
      if (!res.ok) {
        lastErr = `HTTP ${res.status} from ${url}`;
        continue;
      }
      const json = (await res.json()) as {
        name?: string;
        type?: string;
        country?: string;
        startAddress?: string;
        endAddress?: string;
        handle?: string;
        status?: string[];
        entities?: Array<{ handle?: string; roles?: string[]; vcardArray?: [string, Array<[string, Record<string,string>, string, string]>] }>;
      };
      return {
        ip,
        name: json.name ?? null,
        type: json.type ?? null,
        country: json.country ?? null,
        startAddress: json.startAddress ?? null,
        endAddress: json.endAddress ?? null,
        handle: json.handle ?? null,
        status: json.status ?? [],
        entities: (json.entities ?? []).slice(0, 10).map((e) => ({
          handle: e.handle,
          roles: e.roles,
          name: (() => {
            try {
              const arr = e.vcardArray?.[1] ?? [];
              return arr.find((r) => r[0] === "fn")?.[3] ?? undefined;
            } catch {
              return undefined;
            }
          })(),
        })),
        source: url,
      };
    } catch (e) {
      lastErr = `${url}: ${(e as Error).message}`;
    }
  }
  throw new Error(`IP RDAP lookup failed for ${ip}. ${lastErr}`);
}

export interface IpIntelResult {
  ip: string;
  success: boolean;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  asn: number | null;
  asnOrg: string | null;
  asnRoute: string | null;
  isp: string | null;
  org: string | null;
  connectionType: string | null;
  timezone: string | null;
  isProxy: boolean | null;
  isHosting: boolean | null;
  source: string;
}

export async function fetchIpIntel(ip: string): Promise<IpIntelResult> {
  // ipwho.is — free, no key, CORS-friendly, rate-limited
  const url = `https://ipwho.is/${encodeURIComponent(ip)}`;
  const res = await fetchWithTimeout(url, { headers: { "User-Agent": UA } }, 12000);
  if (!res.ok) throw new Error(`IP intelligence HTTP ${res.status}`);
  const j = (await res.json()) as {
    success: boolean;
    message?: string;
    ip?: string;
    country?: string;
    country_code?: string;
    region?: string;
    city?: string;
    latitude?: number;
    longitude?: number;
    connection?: { asn?: number; org?: string; isp?: string; domain?: string; type?: string };
    timezone?: { id?: string };
    security?: { proxy?: boolean; hosting?: boolean };
  };
  if (!j.success) throw new Error(j.message || "IP intelligence lookup failed");
  return {
    ip: j.ip ?? ip,
    success: true,
    country: j.country ?? null,
    countryCode: j.country_code ?? null,
    region: j.region ?? null,
    city: j.city ?? null,
    latitude: j.latitude ?? null,
    longitude: j.longitude ?? null,
    asn: j.connection?.asn ?? null,
    asnOrg: j.connection?.org ?? null,
    asnRoute: j.connection?.domain ?? null,
    isp: j.connection?.isp ?? null,
    org: j.connection?.org ?? null,
    connectionType: j.connection?.type ?? null,
    timezone: j.timezone?.id ?? null,
    isProxy: j.security?.proxy ?? null,
    isHosting: j.security?.hosting ?? null,
    source: url,
  };
}
