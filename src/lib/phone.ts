import { parsePhoneNumberFromString, validatePhoneNumberLength } from "libphonenumber-js/max";
import type { CountryCode, PhoneNumber } from "libphonenumber-js";
// `/max` carries the full numbering metadata, so number types (mobile / fixed / toll-free /
// premium-rate / VoIP / UAN) classify correctly instead of coming back as Unknown.
import { readBodyCapped, safeFetch } from "./fetch-timeout";
import { queryDoH } from "./doh";
import { fetchIpIntel } from "./rdap";
import { normalizeDomain } from "./validate";

export const SAFETY_NOTE =
  "Phone intelligence uses offline ITU numbering metadata (country calling codes and numbering-plan ranges) plus numbers published on the target's own public pages. ReconX performs no subscriber identity lookup, no carrier account query, no person-level data-broker search, and never sends SMS or places calls. Geocoding is country-level only.";

const TYPE_NAMES: Record<string, string> = {
  FIXED_LINE: "Fixed line",
  MOBILE: "Mobile",
  FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
  TOLL_FREE: "Toll free",
  PREMIUM_RATE: "Premium rate",
  SHARED_COST: "Shared cost",
  VOIP: "VoIP",
  PERSONAL_NUMBER: "Personal number",
  PAGER: "Pager",
  UAN: "Universal Access Number (UAN)",
  VOICEMAIL: "Voicemail",
};

/** Offline country → IANA timezone(s) reference (first entry used for local-time estimate). */
const COUNTRY_TZ: Record<string, string[]> = {
  US: ["America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"],
  CA: ["America/Toronto", "America/Vancouver"],
  GB: ["Europe/London"],
  IE: ["Europe/Dublin"],
  DE: ["Europe/Berlin"],
  FR: ["Europe/Paris"],
  ES: ["Europe/Madrid"],
  IT: ["Europe/Rome"],
  NL: ["Europe/Amsterdam"],
  BE: ["Europe/Brussels"],
  CH: ["Europe/Zurich"],
  AT: ["Europe/Vienna"],
  SE: ["Europe/Stockholm"],
  NO: ["Europe/Oslo"],
  DK: ["Europe/Copenhagen"],
  FI: ["Europe/Helsinki"],
  PL: ["Europe/Warsaw"],
  CZ: ["Europe/Prague"],
  PT: ["Europe/Lisbon"],
  GR: ["Europe/Athens"],
  RU: ["Europe/Moscow"],
  UA: ["Europe/Kyiv"],
  TR: ["Europe/Istanbul"],
  IL: ["Asia/Jerusalem"],
  AE: ["Asia/Dubai"],
  SA: ["Asia/Riyadh"],
  QA: ["Asia/Qatar"],
  IN: ["Asia/Kolkata"],
  PK: ["Asia/Karachi"],
  BD: ["Asia/Dhaka"],
  LK: ["Asia/Colombo"],
  CN: ["Asia/Shanghai"],
  JP: ["Asia/Tokyo"],
  KR: ["Asia/Seoul"],
  SG: ["Asia/Singapore"],
  MY: ["Asia/Kuala_Lumpur"],
  TH: ["Asia/Bangkok"],
  VN: ["Asia/Ho_Chi_Minh"],
  ID: ["Asia/Jakarta"],
  PH: ["Asia/Manila"],
  HK: ["Asia/Hong_Kong"],
  TW: ["Asia/Taipei"],
  AU: ["Australia/Sydney", "Australia/Melbourne", "Australia/Perth"],
  NZ: ["Pacific/Auckland"],
  BR: ["America/Sao_Paulo"],
  AR: ["America/Argentina/Buenos_Aires"],
  CL: ["America/Santiago"],
  CO: ["America/Bogota"],
  PE: ["America/Lima"],
  MX: ["America/Mexico_City"],
  ZA: ["Africa/Johannesburg"],
  NG: ["Africa/Lagos"],
  KE: ["Africa/Nairobi"],
  EG: ["Africa/Cairo"],
  MA: ["Africa/Casablanca"],
};

/** Example valid numbers per country — formatting reference only. */
const EXAMPLES: Record<string, string> = {
  US: "+1 201 555 0123", GB: "+44 20 7183 8750", DE: "+49 30 901820", FR: "+33 1 23 45 67 89",
  IN: "+91 91234 56789", AU: "+61 2 9374 4000", CA: "+1 506 234 5678", JP: "+81 3 1234 5678",
  BR: "+55 11 96123 4567", SG: "+65 6123 4567", NL: "+31 6 12345678", ZA: "+27 10 123 4567",
  AE: "+971 50 123 4567", MX: "+52 222 123 4567", IT: "+39 02 1234 5678", ES: "+34 910 12 34 56",
};

export interface PhoneAnalysis {
  input: string;
  normalizedInput: string;
  parseable: boolean;
  valid: boolean;
  possible: boolean;
  possibleReason: string;
  numberType: string;
  numberTypeCode: number;
  e164: string | null;
  international: string | null;
  national: string | null;
  rfc3966: string | null;
  countryCode: number | null;
  countryIso: string | null;
  countryName: string | null;
  nationalNumber: string | null;
  nationalDestinationCodeLength: number;
  extension: string | null;
  italianLeadingZero: boolean;
  isNanpa: boolean;
  geocoding: string | null;
  carrierHint: string | null;
  timezones: string[];
  localTime: string | null;
  exampleNumber: string | null;
  outOfCountryFormat: string | null;
  possibleCountries: string[];
  nonGeographic: boolean;
  error: string | null;
  note: string;
}

function countryName(iso: string | null): string | null {
  if (!iso) return null;
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(iso.toUpperCase()) ?? null;
  } catch {
    return null;
  }
}

function localTimeIn(tz: string): string | null {
  try {
    return new Intl.DateTimeFormat("en-GB", { timeZone: tz, hour: "2-digit", minute: "2-digit", weekday: "short", timeZoneName: "short" }).format(new Date());
  } catch {
    return null;
  }
}

function safe<T>(fn: () => T, fallback: T): T {
  try {
    const v = fn();
    return v === undefined || v === null || v === "" ? fallback : v;
  } catch {
    return fallback;
  }
}

function emptyAnalysis(input: string, error: string): PhoneAnalysis {
  return {
    input,
    normalizedInput: input.trim(),
    parseable: false,
    valid: false,
    possible: false,
    possibleReason: "UNPARSEABLE",
    numberType: "Unknown",
    numberTypeCode: -1,
    e164: null,
    international: null,
    national: null,
    rfc3966: null,
    countryCode: null,
    countryIso: null,
    countryName: null,
    nationalNumber: null,
    nationalDestinationCodeLength: 0,
    extension: null,
    italianLeadingZero: false,
    isNanpa: false,
    geocoding: null,
    carrierHint: null,
    timezones: [],
    localTime: null,
    exampleNumber: null,
    outOfCountryFormat: null,
    possibleCountries: [],
    nonGeographic: false,
    error,
    note: SAFETY_NOTE,
  };
}

export function analyzePhone(raw: string, defaultRegion?: string | null): PhoneAnalysis {
  const input = (raw ?? "").trim();
  if (!input) return emptyAnalysis(input, "No input supplied");

  const normalizedInput = input
    .replace(/^tel:/i, "")
    .replace(/^callto:/i, "")
    .replace(/%20/g, " ")
    .replace(/[.\u00A0]/g, " ")
    .trim();

  const regionHint =
    defaultRegion && /^[A-Za-z]{2}$/.test(defaultRegion) ? (defaultRegion.toUpperCase() as CountryCode) : undefined;

  let parsed: PhoneNumber | undefined;
  try {
    parsed = parsePhoneNumberFromString(normalizedInput, regionHint);
  } catch (e) {
    return emptyAnalysis(input, (e as Error).message || "Could not parse as a phone number");
  }
  if (!parsed) {
    // Retry with digits only (handles stray punctuation the parser rejects)
    try {
      parsed = parsePhoneNumberFromString(normalizedInput.replace(/[^\d+]/g, ""), regionHint);
    } catch {
      parsed = undefined;
    }
  }
  if (!parsed) {
    return emptyAnalysis(input, "The string supplied did not seem to be a phone number (include the country code with a leading + for numbers written in national format)");
  }

  const iso = (safe(() => parsed!.country, undefined) ?? null) as string | null;
  const callingCode = safe(() => parsed!.countryCallingCode, "");
  const typeRaw = safe(() => parsed!.getType(), undefined) as string | undefined;
  const tzs = iso ? COUNTRY_TZ[iso] ?? [] : [];
  const firstTz = tzs[0] ?? null;
  const international = safe(() => parsed!.formatInternational(), null);

  let possibleReason = "IS_POSSIBLE";
  try {
    const r = validatePhoneNumberLength(normalizedInput, regionHint) as unknown;
    possibleReason = Array.isArray(r) ? String(r[0]) : r ? String(r) : "IS_POSSIBLE";
  } catch {
    possibleReason = "UNKNOWN";
  }

  const nanpa = callingCode === "1";
  const isValid = safe(() => parsed!.isValid(), false);
  const isPossible = safe(() => parsed!.isPossible(), false);
  const national = safe(() => parsed!.formatNational(), null);
  const outOfCountry = international ? (nanpa ? national : "011 " + international.replace(/^\+/, "")) : null;

  return {
    input,
    normalizedInput,
    parseable: true,
    valid: isValid,
    possible: isPossible,
    possibleReason,
    numberType: typeRaw ? TYPE_NAMES[typeRaw] ?? typeRaw : isValid || isPossible ? "Unclassified in numbering metadata" : "Unknown",
    numberTypeCode: typeRaw ? 1 : -1,
    e164: safe(() => parsed!.format("E.164"), null),
    international,
    national,
    rfc3966: safe(() => parsed!.getURI(), null),
    countryCode: callingCode ? Number(callingCode) : null,
    countryIso: iso,
    countryName: countryName(iso),
    nationalNumber: safe(() => String(parsed!.nationalNumber), null),
    nationalDestinationCodeLength: 0,
    extension: safe(() => parsed!.ext || null, null),
    italianLeadingZero: false,
    isNanpa: nanpa,
    geocoding: iso ? `${countryName(iso) ?? iso} (country-level, offline metadata)` : "Non-geographic / country not determined",
    carrierHint: null,
    timezones: tzs,
    localTime: firstTz ? localTimeIn(firstTz) : null,
    exampleNumber: iso ? EXAMPLES[iso] ?? null : null,
    outOfCountryFormat: outOfCountry,
    possibleCountries: safe(() => parsed!.getPossibleCountries() as string[], [] as string[]).slice(0, 12),
    nonGeographic: safe(() => parsed!.isNonGeographic(), false),
    error: null,
    note: SAFETY_NOTE,
  };
}

export interface DiscoveredPhone {
  e164: string | null;
  raw: string;
  parsed: boolean;
  valid: boolean;
  numberType: string;
  countryIso: string | null;
  countryName: string | null;
  geocoding: string | null;
  carrierHint: string | null;
  source: string;
  pageUrl: string;
  context: string;
}

const TEL_HREF_RE = /href\s*=\s*["']\s*tel:([^"'?]+)["']/gi;
const SCHEMA_TEL_RE = /"telephone"\s*:\s*"([^"]{5,32})"/gi;
const CALLTO_RE = /href\s*=\s*["']\s*callto:([^"'?]+)["']/gi;
const INTL_RE = /\+\d[\d\s().\-]{7,22}\d/g;
const OO_RE = /\b00\d[\d\s().\-]{8,20}\d\b/g;
const NANPA_RE = /\b(?:\(\d{3}\)\s*|\d{3}[-.\s])\d{3}[-.\s]\d{4}\b/g;

function cleanCandidate(c: string): string {
  return c
    .replace(/&amp;/g, "&")
    .replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)))
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 40);
}

function contextAround(html: string, idx: number): string {
  return html
    .slice(Math.max(0, idx - 90), Math.min(html.length, idx + 90))
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 160);
}

export function extractPhones(html: string, defaultRegion: string | null): { candidates: Array<{ raw: string; context: string }> } {
  const found = new Map<string, string>();
  const patterns: RegExp[] = [TEL_HREF_RE, CALLTO_RE, SCHEMA_TEL_RE, INTL_RE, OO_RE, NANPA_RE];

  for (const re of patterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(html)) !== null) {
      const raw = cleanCandidate(m[1] ?? m[0]);
      if (!raw) continue;
      const digits = raw.replace(/\D/g, "");
      if (digits.length < 7 || digits.length > 16) continue;
      if (/^(19|20)\d{2}$/.test(digits)) continue;
      if (/^0+$/.test(digits) || /^(\d)\1+$/.test(digits)) continue;
      if (!found.has(raw)) found.set(raw, contextAround(html, m.index));
      if (found.size >= 300) break;
    }
  }

  const out: Array<{ raw: string; context: string }> = [];
  for (const [raw, ctx] of found) {
    const a = analyzePhone(raw, defaultRegion);
    if (a.parseable && (a.valid || a.possible)) {
      out.push({ raw: a.e164 ?? raw, context: ctx });
    }
  }
  return { candidates: out.slice(0, 60) };
}

export interface PhoneSearchResult {
  domain: string;
  phones: DiscoveredPhone[];
  count: number;
  pagesFetched: string[];
  pagesFailed: string[];
  countryHint: string | null;
  countryHintSource: string | null;
  searchedAt: string;
  note: string;
}

async function fetchPage(url: string): Promise<{ html: string; finalUrl: string } | null> {
  try {
    const { res, finalUrl } = await safeFetch(
      url,
      { headers: { "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)", Accept: "text/html,application/xhtml+xml,text/plain" } },
      { timeoutMs: 12000, maxRedirects: 3 }
    );
    const ct = res.headers.get("content-type") ?? "";
    if (!/text\/html|text\/plain|application\/xhtml/i.test(ct)) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return null;
    }
    return { html: await readBodyCapped(res, 500_000), finalUrl };
  } catch {
    return null;
  }
}

/** Best-effort region hint derived from the domain's own A record and public IP geodata. */
async function guessRegion(domain: string): Promise<{ region: string | null; source: string | null }> {
  try {
    const a = await queryDoH(domain, "A");
    const ip = a.records[0];
    if (!ip) return { region: null, source: null };
    const intel = await fetchIpIntel(ip);
    return {
      region: intel.countryCode && /^[A-Za-z]{2}$/.test(intel.countryCode) ? intel.countryCode.toUpperCase() : null,
      source: ip,
    };
  } catch {
    return { region: null, source: null };
  }
}

export async function searchPublicPhones(domain: string): Promise<PhoneSearchResult> {
  const d = normalizeDomain(domain);
  const searchedAt = new Date().toISOString();
  const hint = await guessRegion(d);

  const candidateUrls = [`https://${d}`, `https://www.${d}`, `https://${d}/contact`, `https://${d}/about`, `https://${d}/imprint`, `http://${d}`];
  const pagesFetched: string[] = [];
  const pagesFailed: string[] = [];
  const seen = new Set<string>();
  const map = new Map<string, DiscoveredPhone>();

  for (const url of candidateUrls) {
    if (map.size >= 40) break;
    const page = await fetchPage(url);
    if (!page) {
      pagesFailed.push(url);
      continue;
    }
    if (seen.has(page.finalUrl)) continue;
    seen.add(page.finalUrl);
    pagesFetched.push(page.finalUrl);

    const { candidates } = extractPhones(page.html, hint.region);
    for (const c of candidates) {
      if (map.size >= 40) break;
      const a = analyzePhone(c.raw, hint.region);
      const key = a.e164 ?? c.raw;
      if (map.has(key)) continue;
      map.set(key, {
        e164: a.e164,
        raw: c.raw,
        parsed: a.parseable,
        valid: a.valid,
        numberType: a.numberType,
        countryIso: a.countryIso,
        countryName: a.countryName,
        geocoding: a.geocoding,
        carrierHint: a.carrierHint,
        source: "website (public page)",
        pageUrl: page.finalUrl,
        context: c.context,
      });
    }
    await new Promise((r) => setTimeout(r, 150));
  }

  return {
    domain: d,
    phones: [...map.values()].sort((a, b) => (a.e164 ?? a.raw).localeCompare(b.e164 ?? b.raw)),
    count: map.size,
    pagesFetched,
    pagesFailed,
    countryHint: hint.region,
    countryHintSource: hint.source,
    searchedAt,
    note: SAFETY_NOTE,
  };
}

export interface BulkPhoneValidation {
  input: string;
  valid: boolean;
  possible: boolean;
  e164: string | null;
  countryIso: string | null;
  numberType: string;
  issue: string | null;
}

export function validatePhones(list: string[], defaultRegion?: string | null): { results: BulkPhoneValidation[]; checkedAt: string } {
  const results: BulkPhoneValidation[] = [];
  for (const raw of list.slice(0, 100)) {
    const a = analyzePhone(String(raw), defaultRegion);
    let issue: string | null = null;
    if (!a.parseable) issue = a.error || "Unparseable";
    else if (!a.valid && !a.possible) issue = "Not a possible number (" + a.possibleReason + ")";
    else if (!a.valid) issue = "Possible but not a valid allocated number (" + a.possibleReason + ")";
    results.push({ input: String(raw), valid: a.valid, possible: a.possible, e164: a.e164, countryIso: a.countryIso, numberType: a.numberType, issue });
  }
  return { results, checkedAt: new Date().toISOString() };
}
