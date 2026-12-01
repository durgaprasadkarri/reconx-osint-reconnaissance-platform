import { createHash } from "node:crypto";
import sharp from "sharp";
import { readBodyCapped, safeFetch } from "./fetch-timeout";
import { HANDLE_SAFETY, validateHandle } from "./handle-check";

export const PHOTO_SAFETY =
  "Photo Match retrieves only the PUBLIC profile image of the handle you attest you own or are engaged to assess, and reduces it to a fingerprint (SHA-256, dimensions, perceptual hash). ReconX performs no reverse-image search of the open web, no facial recognition, no person identification, and no data-broker or paid-lookup queries. Images are never stored server-side.";

export const PHOTO_BASE_SAFETY = HANDLE_SAFETY;

const UA = "ReconX/1.0 (defensive OSINT; authorized brand-protection checks; contact: security@localhost)";
const MAX_IMAGE_BYTES = 6 * 1024 * 1024;

type SourceKind = "direct" | "json" | "ogimage";

export interface AvatarSource {
  id: string;
  name: string;
  category: string;
  kind: SourceKind;
  /** URL to request. `{u}` is replaced with the (URI-encoded) handle. */
  url: string;
  /** For kind=json: dot path to the image URL inside the JSON document. */
  path?: string;
  note?: string;
  bestEffort?: boolean;
}

export const AVATAR_SOURCES: AvatarSource[] = [
  { id: "github", name: "GitHub", category: "Development", kind: "direct", url: "https://github.com/{u}.png?size=256" },
  { id: "gravatar", name: "Gravatar", category: "Payments & Identity", kind: "direct", url: "https://en.gravatar.com/{u}.png?size=256&d=404", note: "d=404 makes absence explicit." },
  { id: "bitbucket", name: "Bitbucket", category: "Development", kind: "json", url: "https://api.bitbucket.org/2.0/users/{u}", path: "avatar", bestEffort: true },
  { id: "huggingface", name: "Hugging Face", category: "Development", kind: "json", url: "https://huggingface.co/api/users/{u}/overview", path: "avatarUrl" },
  { id: "bsky", name: "Bluesky", category: "Social", kind: "json", url: "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", path: "avatar", note: "Documented public API; bsky.social handles only." },
  { id: "mastodon", name: "Mastodon (mastodon.social)", category: "Social", kind: "json", url: "https://mastodon.social/api/v1/accounts/lookup?acct={u}", path: "avatar", note: "mastodon.social instance only." },
  { id: "keybase", name: "Keybase", category: "Development", kind: "json", url: "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", path: "them.0.pictures.primary.url" },
  { id: "reddit", name: "Reddit", category: "Social", kind: "json", url: "https://www.reddit.com/user/{u}/about.json", path: "data.icon_img", bestEffort: true, note: "Frequently blocks automated clients." },
  { id: "chesscom", name: "Chess.com", category: "Community", kind: "json", url: "https://api.chess.com/pub/player/{u}", path: "avatar", note: "Documented public API." },
  { id: "lichess", name: "Lichess", category: "Community", kind: "json", url: "https://lichess.org/api/user/{u}", path: "avatar", bestEffort: true },
  { id: "wordpress", name: "WordPress.com", category: "Payments & Identity", kind: "json", url: "https://public-api.wordpress.com/rest/v1.1/sites/{u}.wordpress.com", path: "icon.img", bestEffort: true },
  { id: "dockerhub", name: "Docker Hub", category: "Development", kind: "json", url: "https://hub.docker.com/v2/users/{u}/", path: "gravatar_url", bestEffort: true },
  { id: "substack", name: "Substack", category: "Media", kind: "json", url: "https://{u}.substack.com/api/v1/publication", path: "logo_url", bestEffort: true },
  { id: "youtube", name: "YouTube (@handle)", category: "Media", kind: "ogimage", url: "https://www.youtube.com/@{u}" },
  { id: "telegram", name: "Telegram", category: "Social", kind: "ogimage", url: "https://t.me/{u}", note: "Preview page image; a weak signal." },
  { id: "vimeo", name: "Vimeo", category: "Media", kind: "ogimage", url: "https://vimeo.com/{u}" },
  { id: "soundcloud", name: "SoundCloud", category: "Media", kind: "ogimage", url: "https://soundcloud.com/{u}", bestEffort: true },
  { id: "tumblr", name: "Tumblr", category: "Social", kind: "ogimage", url: "https://{u}.tumblr.com", bestEffort: true },
  { id: "steam", name: "Steam", category: "Community", kind: "ogimage", url: "https://steamcommunity.com/id/{u}", bestEffort: true },
  { id: "buymeacoffee", name: "Buy Me a Coffee", category: "Payments & Identity", kind: "ogimage", url: "https://buymeacoffee.com/{u}" },
  { id: "patreon", name: "Patreon", category: "Payments & Identity", kind: "ogimage", url: "https://www.patreon.com/{u}", bestEffort: true, note: "Frequently bot-protected." },
  { id: "aboutme", name: "About.me", category: "Payments & Identity", kind: "ogimage", url: "https://about.me/{u}", bestEffort: true },
];

export interface ImageFingerprint {
  sha256: string;
  bytes: number;
  format: string | null;
  width: number | null;
  height: number | null;
  aHash: string | null;
  dHash: string | null;
  avgBrightness: number | null;
}

export type PhotoStatus = "image_found" | "no_image" | "no_account" | "blocked" | "error";

export interface PhotoResult {
  sourceId: string;
  platform: string;
  category: string;
  status: PhotoStatus;
  profileUrl: string;
  imageUrl: string | null;
  fingerprint: ImageFingerprint | null;
  similarityPct: number | null;
  verdict: string | null;
  signal: string;
  note: string | null;
  latencyMs: number;
}

export interface PhotoSearchResult {
  handle: string;
  reference: (ImageFingerprint & { supplied: true }) | { supplied: false };
  results: PhotoResult[];
  counts: Record<PhotoStatus, number>;
  matches: number;
  imagesFound: number;
  total: number;
  searchedAt: string;
  durationMs: number;
  safety: string;
}

function toHex(buf: Buffer): string {
  return buf.toString("hex");
}

/** Average hash (8×8) + difference hash (9×8) over a grayscale thumbnail. */
export async function fingerprintImage(buf: Buffer): Promise<ImageFingerprint> {
  const sha256 = createHash("sha256").update(buf).digest("hex");

  let width: number | null = null;
  let height: number | null = null;
  let format: string | null = null;
  let aHash: string | null = null;
  let dHash: string | null = null;
  let avgBrightness: number | null = null;

  try {
    const img = sharp(buf, { failOn: "none" });
    const meta = await img.metadata();
    width = meta.width ?? null;
    height = meta.height ?? null;
    format = meta.format ?? null;

    const a = await sharp(buf, { failOn: "none" }).resize(8, 8, { fit: "fill" }).greyscale().raw().toBuffer();
    let sum = 0;
    for (const b of a) sum += b;
    const mean = sum / a.length;
    avgBrightness = Math.round(mean * 10) / 10;
    let bits = "";
    for (const b of a) bits += b >= mean ? "1" : "0";
    aHash = toHex(Buffer.from(bits.padEnd(64, "0").slice(0, 64).match(/.{8}/g)!.map((x) => parseInt(x, 2))));

    const d = await sharp(buf, { failOn: "none" }).resize(9, 8, { fit: "fill" }).greyscale().raw().toBuffer();
    let dbits = "";
    for (let row = 0; row < 8; row++) {
      for (let col = 0; col < 8; col++) {
        dbits += d[row * 9 + col] < d[row * 9 + col + 1] ? "1" : "0";
      }
    }
    dHash = toHex(Buffer.from(dbits.padEnd(64, "0").slice(0, 64).match(/.{8}/g)!.map((x) => parseInt(x, 2))));
  } catch (e) {
    // Undecodable image — the byte hash is still a valid exact-match fingerprint.
    format = null;
    aHash = null;
    dHash = null;
    void e;
  }

  return { sha256, bytes: buf.byteLength, format, width, height, aHash, dHash, avgBrightness };
}

export function hammingDistance(a: string | null, b: string | null): number | null {
  if (!a || !b || a.length !== b.length) return null;
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  let dist = 0;
  for (let i = 0; i < ba.length; i++) {
    let x = ba[i] ^ bb[i];
    while (x) {
      dist += x & 1;
      x >>= 1;
    }
  }
  return dist;
}

export function compareFingerprints(ref: ImageFingerprint, other: ImageFingerprint): { similarityPct: number; verdict: string } {
  if (ref.sha256 === other.sha256) {
    return { similarityPct: 100, verdict: "Identical bytes — exact same image file" };
  }
  const dist = hammingDistance(ref.dHash, other.dHash);
  if (dist === null) {
    const sameDims = ref.width === other.width && ref.height === other.height;
    return {
      similarityPct: 0,
      verdict: sameDims ? "Different bytes, same dimensions (not decodable for perceptual comparison)" : "Different bytes, different dimensions",
    };
  }
  const similarityPct = Math.round(((64 - dist) / 64) * 1000) / 10;
  let verdict: string;
  if (dist <= 4) verdict = `Perceptual match (dHash distance ${dist}/64) — visually the same image`;
  else if (dist <= 10) verdict = `Similar (dHash distance ${dist}/64) — possibly a resized or recoloured variant`;
  else verdict = `Different (dHash distance ${dist}/64)`;
  return { similarityPct, verdict };
}

export function decodeDataUrl(dataUrl: string): { buf: Buffer; mime: string } | null {
  const m = /^data:image\/(png|jpeg|jpg|webp|gif|avif);base64,([A-Za-z0-9+/=]+)$/i.exec(dataUrl.trim());
  if (!m) return null;
  try {
    const buf = Buffer.from(m[2], "base64");
    if (buf.byteLength === 0 || buf.byteLength > MAX_IMAGE_BYTES) return null;
    return { buf, mime: "image/" + m[1].toLowerCase().replace("jpg", "jpeg") };
  } catch {
    return null;
  }
}

function walkPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const key of path.split(".")) {
    if (cur === null || cur === undefined) return undefined;
    if (Array.isArray(cur)) {
      const idx = Number(key);
      cur = Number.isInteger(idx) ? cur[idx] : undefined;
    } else if (typeof cur === "object") {
      cur = (cur as Record<string, unknown>)[key];
    } else {
      return undefined;
    }
  }
  return cur;
}

const OG_IMAGE_RE = /<meta[^>]+(?:property|name)\s*=\s*["'](?:og:image|twitter:image)(?::src)?["'][^>]+content\s*=\s*["']([^"']{4,600})["']/i;
const OG_IMAGE_RE_REV = /<meta[^>]+content\s*=\s*["']([^"']{4,600})["'][^>]+(?:property|name)\s*=\s*["'](?:og:image|twitter:image)(?::src)?["']/i;

async function resolveImageUrl(src: AvatarSource, handle: string, timeoutMs: number): Promise<{ imageUrl: string | null; profileUrl: string; status: PhotoStatus; signal: string }> {
  const url = src.url.replace(/\{u\}/g, encodeURIComponent(handle));
  const profileUrl = src.kind === "ogimage" ? url : url.split("?")[0];

  try {
    const { res, finalUrl } = await safeFetch(url, { headers: { "User-Agent": UA, Accept: src.kind === "json" ? "application/json" : "text/html,application/xhtml+xml,*/*" } }, { timeoutMs, maxRedirects: 3 });
    const status = res.status;

    if (status === 404 || status === 410) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { imageUrl: null, profileUrl, status: "no_account", signal: `HTTP ${status} — service reports this handle/profile does not exist` };
    }
    if (status === 401 || status === 403 || status === 429 || status === 451 || status === 999) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { imageUrl: null, profileUrl, status: "blocked", signal: `HTTP ${status} — access restricted or rate-limited` };
    }
    if (status >= 500) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { imageUrl: null, profileUrl, status: "error", signal: `Upstream HTTP ${status}` };
    }

    if (src.kind === "direct") {
      const ct = res.headers.get("content-type") ?? "";
      if (!/^image\//i.test(ct)) {
        try { await res.arrayBuffer(); } catch { /* ignore */ }
        return { imageUrl: null, profileUrl, status: "no_image", signal: `Response was ${ct || "not an image"} — no profile image at this endpoint` };
      }
      return { imageUrl: finalUrl, profileUrl, status: "image_found", signal: `Direct image endpoint responded ${ct}` };
    }

    if (src.kind === "json") {
      const body = await readBodyCapped(res, 300_000);
      if (/client challenge|captcha|attention required/i.test(body)) {
        return { imageUrl: null, profileUrl, status: "blocked", signal: "API returned a bot-challenge page" };
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(body);
      } catch {
        return { imageUrl: null, profileUrl, status: "error", signal: "Response was not parseable JSON" };
      }
      const value = walkPath(parsed, src.path ?? "");
      const imageUrl = typeof value === "string" && /^https?:\/\//i.test(value) ? value : null;
      if (!imageUrl) {
        const errField = walkPath(parsed, "error") ?? walkPath(parsed, "message");
        const errText = typeof errField === "string" ? errField : "";
        if (/not found|does not exist|no such|invalid/i.test(errText)) {
          return { imageUrl: null, profileUrl, status: "no_account", signal: `API: ${errText.slice(0, 90)}` };
        }
        return { imageUrl: null, profileUrl, status: "no_image", signal: `Profile record exists but no image at "${src.path}"` };
      }
      return { imageUrl, profileUrl, status: "image_found", signal: `Public API exposed an avatar URL (${src.path})` };
    }

    // ogimage
    const body = await readBodyCapped(res, 400_000);
    if (/client challenge|captcha|attention required|are you a robot/i.test(body)) {
      return { imageUrl: null, profileUrl, status: "blocked", signal: "Page served a bot-challenge instead of content" };
    }
    if (/page not found|doesn't exist|not available|no such user|404/i.test(body) && /<title>[^<]*(not found|error|404)/i.test(body)) {
      return { imageUrl: null, profileUrl, status: "no_account", signal: "Page title indicates the profile does not exist" };
    }
    const m = OG_IMAGE_RE.exec(body) ?? OG_IMAGE_RE_REV.exec(body);
    const candidate = m?.[1]?.replace(/&amp;/g, "&").trim();
    if (!candidate) {
      return { imageUrl: null, profileUrl, status: "no_image", signal: "No og:image / twitter:image meta tag on the profile page" };
    }
    const imageUrl = candidate.startsWith("//") ? "https:" + candidate : new URL(candidate, finalUrl).toString();
    return { imageUrl, profileUrl, status: "image_found", signal: "Profile page published an og:image" };
  } catch (e) {
    const err = e as Error;
    const msg = err.name === "AbortError" ? `request timed out after ${timeoutMs}ms` : err.message;
    const dnsAbsent = /ENOTFOUND|EAI_AGAIN|getaddrinfo/i.test(msg + " " + String((err as unknown as { cause?: { code?: string } }).cause?.code ?? ""));
    if (dnsAbsent && src.url.includes("{u}.")) {
      return { imageUrl: null, profileUrl, status: "no_account", signal: "Subdomain does not resolve (NXDOMAIN) — handle not registered" };
    }
    return { imageUrl: null, profileUrl, status: /blocked|restricted|refused/i.test(msg) ? "blocked" : "error", signal: msg.slice(0, 160) };
  }
}

async function fetchImageBytes(imageUrl: string, timeoutMs: number): Promise<{ buf: Buffer | null; signal: string }> {
  try {
    const { res } = await safeFetch(imageUrl, { headers: { "User-Agent": UA, Accept: "image/*,*/*" } }, { timeoutMs, maxRedirects: 3 });
    if (res.status !== 200) {
      try { await res.arrayBuffer(); } catch { /* ignore */ }
      return { buf: null, signal: `Image request returned HTTP ${res.status}` };
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.byteLength === 0) return { buf: null, signal: "Image response was empty" };
    if (buf.byteLength > MAX_IMAGE_BYTES) return { buf: null, signal: `Image exceeds the ${Math.round(MAX_IMAGE_BYTES / 1024 / 1024)}MB cap` };
    return { buf, signal: "Retrieved " + buf.byteLength + " bytes" };
  } catch (e) {
    const err = e as Error;
    return { buf: null, signal: (err.name === "AbortError" ? "image fetch timed out" : err.message).slice(0, 140) };
  }
}

export async function searchPhotos(
  handle: string,
  opts: { sources?: string[]; referenceDataUrl?: string | null; timeoutMs?: number; concurrency?: number } = {}
): Promise<PhotoSearchResult> {
  const startedAt = Date.now();
  const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 10000, 4000), 20000);
  const concurrency = Math.min(Math.max(opts.concurrency ?? 5, 1), 8);

  const wanted = opts.sources && opts.sources.length > 0
    ? AVATAR_SOURCES.filter((s) => opts.sources!.includes(s.id)).slice(0, 30)
    : AVATAR_SOURCES.slice(0, 30);

  let reference: PhotoSearchResult["reference"] = { supplied: false };
  if (opts.referenceDataUrl) {
    const decoded = decodeDataUrl(opts.referenceDataUrl);
    if (!decoded) throw new Error("Reference image must be a PNG/JPEG/WEBP/GIF/AVIF data URL under 6MB");
    const fp = await fingerprintImage(decoded.buf);
    if (!fp.format || (!fp.width && !fp.dHash)) {
      throw new Error("Reference image could not be decoded — the file is corrupt or not a real image, so similarity comparison would be meaningless");
    }
    reference = { supplied: true, ...fp };
  }

  const queue = [...wanted];
  const results: PhotoResult[] = [];

  async function worker() {
    while (queue.length > 0) {
      const src = queue.shift();
      if (!src) break;
      const t0 = Date.now();
      const resolved = await resolveImageUrl(src, handle, timeoutMs);

      let fingerprint: ImageFingerprint | null = null;
      let similarityPct: number | null = null;
      let verdict: string | null = null;
      let signal = resolved.signal;
      let status = resolved.status;

      if (resolved.imageUrl && status === "image_found") {
        const img = await fetchImageBytes(resolved.imageUrl, timeoutMs);
        if (img.buf) {
          fingerprint = await fingerprintImage(img.buf);
          signal = img.signal + " • " + (fingerprint.format ?? "unknown format") + (fingerprint.width ? ` ${fingerprint.width}×${fingerprint.height}` : "");
          if (reference.supplied) {
            const cmp = compareFingerprints(reference, fingerprint);
            similarityPct = cmp.similarityPct;
            verdict = cmp.verdict;
          }
        } else {
          status = "error";
          signal = img.signal;
        }
      }

      results.push({
        sourceId: src.id,
        platform: src.name,
        category: src.category,
        status,
        profileUrl: resolved.profileUrl,
        imageUrl: resolved.imageUrl,
        fingerprint,
        similarityPct,
        verdict,
        signal,
        note: src.note ?? null,
        latencyMs: Date.now() - t0,
      });
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, wanted.length) }, () => worker()));

  const order: Record<string, number> = {};
  wanted.forEach((w, i) => { order[w.id] = i; });
  results.sort((a, b) => (order[a.sourceId] ?? 999) - (order[b.sourceId] ?? 999));

  const counts: Record<PhotoStatus, number> = { image_found: 0, no_image: 0, no_account: 0, blocked: 0, error: 0 };
  for (const r of results) counts[r.status] += 1;
  const imagesFound = results.filter((r) => r.fingerprint).length;
  const matches = reference.supplied ? results.filter((r) => r.similarityPct !== null && r.similarityPct >= 85).length : 0;

  return {
    handle,
    reference,
    results,
    counts,
    matches,
    imagesFound,
    total: results.length,
    searchedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    safety: PHOTO_SAFETY,
  };
}

export function photoSourceCatalogue() {
  return AVATAR_SOURCES.map((s) => ({
    id: s.id,
    name: s.name,
    category: s.category,
    kind: s.kind,
    bestEffort: Boolean(s.bestEffort),
    note: s.note ?? null,
  }));
}

export { validateHandle };
