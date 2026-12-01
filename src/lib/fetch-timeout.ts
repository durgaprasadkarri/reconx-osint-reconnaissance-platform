import { assertSafeOutboundHost } from "./validate";

export async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 15000
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...init,
      signal: controller.signal,
      redirect: init.redirect ?? "follow",
    });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * SSRF-safe fetch for user-supplied hosts:
 * - only http/https
 * - blocks metadata hostnames/IPs (incl. DNS rebinding pre-check)
 * - manual redirect chain validation (maxRedirects)
 */
export async function safeFetch(
  url: string,
  init: RequestInit = {},
  opts: { timeoutMs?: number; maxRedirects?: number; maxBytes?: number } = {}
): Promise<{ res: Response; finalUrl: string; chain: string[] }> {
  const timeoutMs = opts.timeoutMs ?? 15000;
  const maxRedirects = opts.maxRedirects ?? 3;
  let current = url;
  const chain: string[] = [];

  for (let i = 0; i <= maxRedirects; i++) {
    const parsed = new URL(current);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Blocked protocol: ${parsed.protocol}`);
    }
    if (parsed.username || parsed.password) {
      throw new Error("Blocked: credentials in URL are not allowed");
    }
    const port = parsed.port ? parseInt(parsed.port, 10) : parsed.protocol === "https:" ? 443 : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid port");
    await assertSafeOutboundHost(parsed.hostname);

    chain.push(current);
    const res = await fetchWithTimeout(
      current,
      { ...init, redirect: "manual" },
      timeoutMs
    );

    const status = res.status;
    if ([301, 302, 303, 307, 308].includes(status)) {
      const loc = res.headers.get("location");
      // consume body to free socket
      try {
        await res.arrayBuffer();
      } catch {
        /* ignore */
      }
      if (!loc) throw new Error(`Redirect (${status}) without Location header`);
      if (i === maxRedirects) throw new Error("Too many redirects");
      current = new URL(loc, current).toString();
      continue;
    }
    return { res, finalUrl: current, chain };
  }
  throw new Error("Too many redirects");
}

export async function readBodyCapped(res: Response, maxBytes = 600_000): Promise<string> {
  const buf = await res.arrayBuffer();
  const sliced = buf.byteLength > maxBytes ? buf.slice(0, maxBytes) : buf;
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(sliced);
  } catch {
    return Buffer.from(sliced).toString("utf8");
  }
}
