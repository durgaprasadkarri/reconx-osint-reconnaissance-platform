import { readBodyCapped, safeFetch } from "./fetch-timeout";

export type HandleStatus = "found" | "not_found" | "inconclusive" | "blocked" | "error";

export interface PlatformDef {
  id: string;
  name: string;
  category: "Development" | "Social" | "Media" | "Community" | "Payments & Identity";
  url: string;
  /** True when the service is a SPA / returns 200 for everything, so a 200 cannot prove presence. */
  soft404?: boolean;
  notFoundHints?: string[];
  foundHints?: string[];
  /** True when the handle forms a subdomain — NXDOMAIN then proves the handle is not registered. */
  subdomain?: boolean;
  /** Use the documented public JSON API instead of HTML scraping. */
  json?: { foundKeys: string[] };
  note?: string;
}

/**
 * Public profile URL patterns. Detection is deliberately conservative:
 * a platform is only reported as "found" when the response positively indicates the
 * handle exists (a real 404 for absence, or an explicit marker in the body/API).
 * Anything ambiguous is reported as "inconclusive" rather than guessed.
 */
export const PLATFORMS: PlatformDef[] = [
  // ---- Development ----
  { id: "github", name: "GitHub", category: "Development", url: "https://github.com/{u}", notFoundHints: ["page not found", "this is not the web page you are looking for"] },
  { id: "gitlab", name: "GitLab", category: "Development", url: "https://gitlab.com/{u}", notFoundHints: ["page not found", "whoops, we couldn't find"] },
  { id: "bitbucket", name: "Bitbucket", category: "Development", url: "https://bitbucket.org/{u}/", notFoundHints: ["page not found"] },
  { id: "npm", name: "npm", category: "Development", url: "https://www.npmjs.com/~{u}", notFoundHints: ["not found", "404"] },
  { id: "pypi", name: "PyPI", category: "Development", url: "https://pypi.org/user/{u}/", soft404: true, note: "Serves a bot-challenge page to automated clients, so a 200 does not prove presence." },
  { id: "huggingface", name: "Hugging Face", category: "Development", url: "https://huggingface.co/{u}", notFoundHints: ["sorry, we can't find", "404"] },
  { id: "codepen", name: "CodePen", category: "Development", url: "https://codepen.io/{u}", notFoundHints: ["page not found", "404"] },
  { id: "devto", name: "DEV Community", category: "Development", url: "https://dev.to/{u}", notFoundHints: ["404", "page not found"] },
  { id: "keybase", name: "Keybase", category: "Development", url: "https://keybase.io/{u}", notFoundHints: ["not found", "404"] },
  { id: "sourceforge", name: "SourceForge", category: "Development", url: "https://sourceforge.net/u/{u}", notFoundHints: ["page not found"] },
  { id: "dockerhub", name: "Docker Hub", category: "Development", url: "https://hub.docker.com/u/{u}", soft404: true, note: "Single-page app — presence cannot be confirmed from the HTTP response alone." },
  { id: "kaggle", name: "Kaggle", category: "Development", url: "https://www.kaggle.com/{u}", soft404: true, note: "Single-page app — inconclusive by design." },
  { id: "stackoverflow", name: "Stack Overflow (search)", category: "Development", url: "https://stackoverflow.com/users?SearchOn=Users&tab=Reputation&q={u}", soft404: true, note: "Numeric user IDs only; this is a user search page, so results are inconclusive." },

  // ---- Social ----
  { id: "reddit", name: "Reddit", category: "Social", url: "https://www.reddit.com/user/{u}", notFoundHints: ["page not found", "whoa there"] },
  { id: "mastodon", name: "Mastodon (mastodon.social)", category: "Social", url: "https://mastodon.social/@{u}", notFoundHints: ["page isn't here", "404"], note: "Only checks the mastodon.social instance; other instances are separate." },
  { id: "bsky", name: "Bluesky", category: "Social", url: "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", json: { foundKeys: ["did", "handle"] }, note: "Uses Bluesky's documented public API (bsky.social handles only)." },
  { id: "twitter", name: "X / Twitter", category: "Social", url: "https://x.com/{u}", soft404: true, note: "JavaScript-gated and bot-protected; presence cannot be verified from a server-side request." },
  { id: "instagram", name: "Instagram", category: "Social", url: "https://www.instagram.com/{u}/", soft404: true, note: "Aggressively bot-protected; expect blocked/inconclusive." },
  { id: "facebook", name: "Facebook", category: "Social", url: "https://www.facebook.com/{u}", soft404: true, note: "Login walls make responses ambiguous." },
  { id: "linkedin", name: "LinkedIn", category: "Social", url: "https://www.linkedin.com/in/{u}", soft404: true, note: "Blocks automated access (403/999)." },
  { id: "tumblr", name: "Tumblr", category: "Social", url: "https://{u}.tumblr.com", subdomain: true, notFoundHints: ["not found", "doesn't exist"] },
  { id: "pinterest", name: "Pinterest", category: "Social", url: "https://www.pinterest.com/{u}/", soft404: true, note: "Frequently blocks datacenter requests." },
  { id: "threads", name: "Threads", category: "Social", url: "https://www.threads.net/@{u}", soft404: true, note: "Single-page app." },
  { id: "telegram", name: "Telegram", category: "Social", url: "https://t.me/{u}", foundHints: ["tgme_page_title", "send message"], notFoundHints: ["if you have telegram, you can contact"], soft404: true, note: "Preview pages render for many handles; treat as a weak signal." },
  { id: "snapchat", name: "Snapchat", category: "Social", url: "https://www.snapchat.com/add/{u}", soft404: true, note: "Single-page app." },

  // ---- Media ----
  { id: "youtube", name: "YouTube (@handle)", category: "Media", url: "https://www.youtube.com/@{u}", notFoundHints: ["this page isn't available", "404"] },
  { id: "vimeo", name: "Vimeo", category: "Media", url: "https://vimeo.com/{u}", notFoundHints: ["page not found", "404"] },
  { id: "soundcloud", name: "SoundCloud", category: "Media", url: "https://soundcloud.com/{u}", notFoundHints: ["page not found", "404"] },
  { id: "flickr", name: "Flickr", category: "Media", url: "https://www.flickr.com/photos/{u}", notFoundHints: ["not found", "404"] },
  { id: "medium", name: "Medium", category: "Media", url: "https://medium.com/@{u}", notFoundHints: ["page not found", "404"] },
  { id: "substack", name: "Substack", category: "Media", url: "https://{u}.substack.com", subdomain: true, notFoundHints: ["page not found"] },
  { id: "bandcamp", name: "Bandcamp", category: "Media", url: "https://{u}.bandcamp.com", subdomain: true, notFoundHints: ["page not found"] },
  { id: "lastfm", name: "Last.fm", category: "Media", url: "https://www.last.fm/user/{u}", notFoundHints: ["page not found", "404"] },
  { id: "dribbble", name: "Dribbble", category: "Media", url: "https://dribbble.com/{u}", notFoundHints: ["page not found", "404"] },
  { id: "behance", name: "Behance", category: "Media", url: "https://www.behance.net/{u}", soft404: true, note: "Often bot-protected." },
  { id: "twitch", name: "Twitch", category: "Media", url: "https://www.twitch.tv/{u}", soft404: true, note: "Single-page app." },
  { id: "tiktok", name: "TikTok", category: "Media", url: "https://www.tiktok.com/@{u}", soft404: true, note: "Bot-protected; expect blocked/inconclusive." },

  // ---- Community ----
  { id: "hackernews", name: "Hacker News", category: "Community", url: "https://news.ycombinator.com/user?id={u}", notFoundHints: ["no such user"], foundHints: ["created:"] },
  { id: "steam", name: "Steam", category: "Community", url: "https://steamcommunity.com/id/{u}", notFoundHints: ["the specified profile could not be found", "steam community :: error"] },
  { id: "chesscom", name: "Chess.com", category: "Community", url: "https://www.chess.com/member/{u}", notFoundHints: ["page not found", "404"] },
  { id: "lichess", name: "Lichess", category: "Community", url: "https://lichess.org/@/{u}", notFoundHints: ["page not found", "404"] },
  { id: "archiveorg", name: "Archive.org", category: "Community", url: "https://archive.org/details/@{u}", soft404: true, note: "Renders a generic landing page for absent handles — inconclusive by design." },
  { id: "producthunt", name: "Product Hunt", category: "Community", url: "https://www.producthunt.com/@{u}", soft404: true, note: "Single-page app." },
  { id: "duolingo", name: "Duolingo", category: "Community", url: "https://www.duolingo.com/profile/{u}", soft404: true, note: "Single-page app." },

  // ---- Payments & identity ----
  { id: "paypal", name: "PayPal.me", category: "Payments & Identity", url: "https://paypal.me/{u}", soft404: true, note: "Unavailable links still render a shell page." },
  { id: "buymeacoffee", name: "Buy Me a Coffee", category: "Payments & Identity", url: "https://buymeacoffee.com/{u}", notFoundHints: ["page not found", "404"] },
  { id: "patreon", name: "Patreon", category: "Payments & Identity", url: "https://www.patreon.com/{u}", soft404: true, note: "Frequently bot-protected." },
  { id: "gravatar", name: "Gravatar", category: "Payments & Identity", url: "https://en.gravatar.com/{u}", notFoundHints: ["not found", "404"] },
  { id: "aboutme", name: "About.me", category: "Payments & Identity", url: "https://about.me/{u}", notFoundHints: ["page not found", "404"] },
  { id: "wordpress", name: "WordPress.com", category: "Payments & Identity", url: "https://{u}.wordpress.com", subdomain: true, notFoundHints: ["doesn't exist", "not found"] },
];

/** Body markers that mean the service challenged/blocked the automated request. */
const BLOCKED_HINTS = [
  "client challenge",
  "attention required",
  "access denied",
  "are you a robot",
  "please verify you are a human",
  "captcha",
  "request blocked",
  "enable javascript and cookies to continue",
  "checking your browser",
];

export interface HandleResult {
  platformId: string;
  platform: string;
  category: string;
  url: string;
  status: HandleStatus;
  httpStatus: number | null;
  latencyMs: number;
  signal: string;
  note: string | null;
}

export interface HandleSearchResult {
  handle: string;
  results: HandleResult[];
  counts: Record<HandleStatus, number>;
  total: number;
  found: number;
  coveragePct: number;
  searchedAt: string;
  durationMs: number;
  safety: string;
}

export const HANDLE_SAFETY =
  "Handle presence checks are intended for brand-protection, impersonation detection and authorized assessments of accounts your organization owns or is engaged to review. ReconX requests only public profile URLs, records a presence status and HTTP signal, and does not harvest names, bios, photos, follower counts or any other personal data. Do not use this to profile private individuals.";

export const HANDLE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,38}[a-zA-Z0-9]$/;

export function validateHandle(raw: string): { handle: string | null; error?: string } {
  const h = (raw ?? "").trim().replace(/^@+/, "");
  if (!h) return { handle: null, error: "Handle is required" };
  if (h.length < 2) return { handle: null, error: "Handle must be at least 2 characters" };
  if (h.length > 40) return { handle: null, error: "Handle must be 40 characters or fewer" };
  if (!HANDLE_RE.test(h)) {
    return { handle: null, error: "Handle may only contain letters, numbers, dot, underscore and hyphen (no spaces, slashes or @ symbols)" };
  }
  return { handle: h };
}

function matches(body: string, hints?: string[]): string | null {
  if (!hints || hints.length === 0) return null;
  const lower = body.toLowerCase();
  for (const h of hints) {
    if (lower.includes(h.toLowerCase())) return h;
  }
  return null;
}

async function checkOne(def: PlatformDef, handle: string, timeoutMs: number): Promise<HandleResult> {
  const url = def.url.replace(/\{u\}/g, encodeURIComponent(handle));
  const started = Date.now();
  const base = {
    platformId: def.id,
    platform: def.name,
    category: def.category,
    url,
    note: def.note ?? null,
  };

  try {
    const { res } = await safeFetch(
      url,
      {
        headers: {
          "User-Agent": "ReconX/1.0 (defensive OSINT; authorized brand-protection checks; contact: security@localhost)",
          Accept: def.json ? "application/json" : "text/html,application/xhtml+xml",
        },
      },
      { timeoutMs, maxRedirects: 3 }
    );
    const latencyMs = Date.now() - started;
    const status = res.status;

    if (status === 404 || status === 410) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { ...base, status: "not_found", httpStatus: status, latencyMs, signal: `HTTP ${status} — service reports this handle does not exist` };
    }
    if (status === 401 || status === 403 || status === 429 || status === 451 || status === 999) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { ...base, status: "blocked", httpStatus: status, latencyMs, signal: `HTTP ${status} — access restricted or rate-limited; presence cannot be determined` };
    }
    if (status >= 500) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { ...base, status: "error", httpStatus: status, latencyMs, signal: `Upstream HTTP ${status}` };
    }
    if (status < 200 || status >= 400) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { ...base, status: "inconclusive", httpStatus: status, latencyMs, signal: `Unexpected HTTP ${status}` };
    }

    const body = await readBodyCapped(res, 200_000);

    if (def.json) {
      try {
        const j = JSON.parse(body) as Record<string, unknown>;
        const hit = def.json.foundKeys.find((k) => j[k] !== undefined && j[k] !== null);
        if (hit) {
          return { ...base, status: "found", httpStatus: status, latencyMs, signal: `Public API returned a profile record (${hit} present)` };
        }
        const errMsg = typeof j["message"] === "string" ? j["message"] : typeof j["error"] === "string" ? j["error"] : "";
        return { ...base, status: "not_found", httpStatus: status, latencyMs, signal: `Public API returned no profile record${errMsg ? " — " + errMsg.slice(0, 80) : ""}` };
      } catch {
        return { ...base, status: "inconclusive", httpStatus: status, latencyMs, signal: "Response was not parseable JSON" };
      }
    }

    const blockedHit = matches(body, BLOCKED_HINTS);
    if (blockedHit) {
      return { ...base, status: "blocked", httpStatus: status, latencyMs, signal: `Body contains access-challenge marker "${blockedHit}" — presence cannot be determined` };
    }

    const notFoundHit = matches(body, def.notFoundHints);
    if (notFoundHit) {
      return { ...base, status: "not_found", httpStatus: status, latencyMs, signal: `Body contains absence marker "${notFoundHit}"` };
    }
    const foundHit = matches(body, def.foundHints);
    if (foundHit) {
      return { ...base, status: "found", httpStatus: status, latencyMs, signal: `Body contains presence marker "${foundHit}"` };
    }
    if (def.soft404) {
      return { ...base, status: "inconclusive", httpStatus: status, latencyMs, signal: `HTTP ${status} with no definitive marker — this service renders pages regardless of handle existence` };
    }
    return { ...base, status: "found", httpStatus: status, latencyMs, signal: `HTTP ${status} and this service returns 404 for absent handles` };
  } catch (e) {
    const err = e as Error;
    const latencyMs = Date.now() - started;
    const msg = err.name === "AbortError" ? `request timed out after ${timeoutMs}ms` : err.message;
    const causeCode = String((err as unknown as { cause?: { code?: string } }).cause?.code ?? "");
    const dnsAbsent = /ENOTFOUND|EAI_AGAIN|getaddrinfo/i.test(msg + " " + causeCode);
    if (dnsAbsent && def.subdomain) {
      return {
        ...base,
        status: "not_found",
        httpStatus: null,
        latencyMs,
        signal: "Subdomain does not resolve (NXDOMAIN) — this handle is not registered on the service",
      };
    }
    const blocked = /blocked|restricted|refused/i.test(msg);
    return {
      ...base,
      status: blocked ? "blocked" : "error",
      httpStatus: null,
      latencyMs,
      signal: msg.slice(0, 160),
    };
  }
}

export async function searchHandle(
  handle: string,
  opts: { platforms?: string[]; timeoutMs?: number; concurrency?: number } = {}
): Promise<HandleSearchResult> {
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 9000, 3000), 15000);
  const concurrency = Math.min(Math.max(opts.concurrency ?? 6, 1), 10);
  const startedAt = Date.now();

  const wanted = opts.platforms && opts.platforms.length > 0
    ? PLATFORMS.filter((p) => opts.platforms!.includes(p.id)).slice(0, 60)
    : PLATFORMS.slice(0, 60);

  const queue = [...wanted];
  const results: HandleResult[] = [];

  async function worker() {
    while (queue.length > 0) {
      const def = queue.shift();
      if (!def) break;
      results.push(await checkOne(def, handle, timeoutMs));
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, wanted.length) }, () => worker()));

  const order: Record<string, number> = {};
  wanted.forEach((w, i) => { order[w.id] = i; });
  results.sort((a, b) => (order[a.platformId] ?? 999) - (order[b.platformId] ?? 999));

  const counts: Record<HandleStatus, number> = { found: 0, not_found: 0, inconclusive: 0, blocked: 0, error: 0 };
  for (const r of results) counts[r.status] += 1;
  const determined = counts.found + counts.not_found;

  return {
    handle,
    results,
    counts,
    total: results.length,
    found: counts.found,
    coveragePct: results.length ? Math.round((determined / results.length) * 100) : 0,
    searchedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    safety: HANDLE_SAFETY,
  };
}

export function platformCatalogue() {
  return PLATFORMS.map((p) => ({
    id: p.id,
    name: p.name,
    category: p.category,
    urlTemplate: p.url,
    reliable: !p.soft404 && !p.json ? true : Boolean(p.json),
    note: p.note ?? null,
  }));
}
