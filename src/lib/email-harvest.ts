import validator from "validator";
import { queryDoH } from "./doh";
import { safeFetch, readBodyCapped } from "./fetch-timeout";

export interface HarvestedEmail {
  email: string;
  domain: string;
  source: string;
  validFormat: boolean;
  mxFound: boolean | null;
  pageUrl: string;
}

const EMAIL_RE = /[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}/g;

const IMAGE_EXT = new Set(["png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "css", "js"]);

function extractEmails(html: string): string[] {
  const found = new Set<string>();
  const matches = html.match(EMAIL_RE) ?? [];
  for (let m of matches) {
    m = m.trim().toLowerCase();
    if (m.length > 254) continue;
    const [local, domain] = m.split("@");
    if (!local || !domain) continue;
    if (local.length > 64) continue;
    if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) continue;
    if (domain.startsWith("-") || domain.startsWith(".") || domain.includes("..")) continue;
    const tld = domain.split(".").pop() ?? "";
    if (IMAGE_EXT.has(tld) && /\.(png|jpe?g|gif|webp|svg)$/.test(m)) continue;
    // skip obvious non-emails
    if (m.endsWith(".png") || m.endsWith(".jpg") || m.endsWith(".jpeg") || m.endsWith(".gif") || m.endsWith(".webp")) continue;
    if (!validator.isEmail(m, { allow_utf8_local_part: false })) continue;
    found.add(m);
  }
  // de-obfuscated: john [at] example [dot] com
  const deob = html
    .replace(/\[at\]|\(at\)|\s+at\s+/gi, "@")
    .replace(/\[dot\]|\(dot\)|\s+dot\s+/gi, ".");
  if (deob !== html) {
    const m2 = deob.match(EMAIL_RE) ?? [];
    for (let m of m2) {
      m = m.trim().toLowerCase();
      if (m.length > 254) continue;
      if (!validator.isEmail(m)) continue;
      found.add(m);
    }
  }
  return [...found].slice(0, 200);
}

async function fetchPage(url: string): Promise<{ html: string; finalUrl: string } | null> {
  try {
    const { res, finalUrl } = await safeFetch(
      url,
      {
        headers: {
          "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)",
          Accept: "text/html,application/xhtml+xml,text/plain",
        },
      },
      { timeoutMs: 12000, maxRedirects: 3 }
    );
    const ct = res.headers.get("content-type") ?? "";
    if (!/text\/html|text\/plain|application\/xhtml/i.test(ct)) {
      try {
        await res.arrayBuffer();
      } catch {
        /* ignore */
      }
      return null;
    }
    const html = await readBodyCapped(res, 500_000);
    return { html, finalUrl };
  } catch {
    return null;
  }
}

async function checkMx(domain: string, cache: Map<string, boolean | null>): Promise<boolean | null> {
  if (cache.has(domain)) return cache.get(domain) ?? null;
  try {
    const r = await queryDoH(domain, "MX");
    const found = r.records.length > 0;
    cache.set(domain, found);
    return found;
  } catch {
    cache.set(domain, null);
    return null;
  }
}

export interface EmailSearchResult {
  domain: string;
  emails: HarvestedEmail[];
  count: number;
  pagesFetched: string[];
  pagesFailed: string[];
  searchedAt: string;
  note: string;
}

export async function searchPublicEmails(domain: string): Promise<EmailSearchResult> {
  const d = domain.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0] ?? "";
  const searchedAt = new Date().toISOString();
  const candidates = [
    `https://${d}`,
    `https://www.${d}`,
    `https://${d}/contact`,
    `https://${d}/about`,
    `http://${d}`,
  ];
  const seenPages = new Set<string>();
  const pagesFetched: string[] = [];
  const pagesFailed: string[] = [];
  const emailMap = new Map<string, HarvestedEmail>();

  for (const url of candidates.slice(0, 5)) {
    if (emailMap.size >= 100) break;
    const page = await fetchPage(url);
    if (!page) {
      pagesFailed.push(url);
      continue;
    }
    if (seenPages.has(page.finalUrl)) continue;
    seenPages.add(page.finalUrl);
    pagesFetched.push(page.finalUrl);
    const emails = extractEmails(page.html);
    for (const e of emails) {
      if (emailMap.has(e)) continue;
      const edomain = e.split("@")[1] ?? "";
      emailMap.set(e, {
        email: e,
        domain: edomain,
        source: "website-harvest (public page)",
        validFormat: validator.isEmail(e),
        mxFound: null,
        pageUrl: page.finalUrl,
      });
      if (emailMap.size >= 100) break;
    }
    // small politeness delay
    await new Promise((r) => setTimeout(r, 150));
  }

  // MX validation (unique domains only, capped)
  const mxCache = new Map<string, boolean | null>();
  const uniqueDomains = [...new Set([...emailMap.values()].map((v) => v.domain))].slice(0, 25);
  await Promise.all(
    uniqueDomains.map(async (ed) => {
      await checkMx(ed, mxCache);
    })
  );
  for (const entry of emailMap.values()) {
    entry.mxFound = mxCache.get(entry.domain) ?? null;
  }

  return {
    domain: d,
    emails: [...emailMap.values()].sort((a, b) => a.email.localeCompare(b.email)),
    count: emailMap.size,
    pagesFetched,
    pagesFailed,
    searchedAt,
    note: "Emails are harvested only from publicly accessible website pages of the target domain (no mailbox access, no brute-force, no credential probing). External email-breach or paid-enrichment APIs are not queried.",
  };
}

export interface EmailValidation {
  email: string;
  domain: string | null;
  validFormat: boolean;
  mxFound: boolean | null;
  issues: string[];
}

export async function validateEmails(emails: string[]): Promise<{ results: EmailValidation[]; checkedAt: string }> {
  const checkedAt = new Date().toISOString();
  const cache = new Map<string, boolean | null>();
  const results: EmailValidation[] = [];
  for (const raw of emails.slice(0, 100)) {
    const email = raw.trim().toLowerCase();
    const issues: string[] = [];
    const validFormat = validator.isEmail(email, { allow_utf8_local_part: false });
    if (!validFormat) issues.push("Fails RFC email-format validation");
    if (email.length > 254) issues.push("Exceeds 254-character maximum");
    const domain = email.includes("@") ? email.split("@")[1] ?? null : null;
    let mxFound: boolean | null = null;
    if (domain && validFormat) {
      mxFound = await checkMx(domain, cache);
      if (mxFound === false) issues.push(`No MX records for ${domain} (mail may be undeliverable)`);
      if (mxFound === null) issues.push(`MX lookup unavailable for ${domain}`);
    }
    results.push({ email, domain, validFormat, mxFound, issues });
  }
  return { results, checkedAt };
}
