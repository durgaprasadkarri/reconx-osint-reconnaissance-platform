type Bucket = { count: number; resetAt: number };
const buckets = new Map<string, Bucket>();

function clientIp(req: Request): string {
  const fwd = req.headers.get("x-forwarded-for");
  if (fwd) return fwd.split(",")[0]?.trim() || "unknown";
  const real = req.headers.get("x-real-ip");
  if (real) return real.trim();
  return "unknown";
}

export function rateLimit(
  req: Request,
  opts: { key: string; limit: number; windowMs: number }
): { allowed: boolean; remaining: number; resetInMs: number } {
  const ip = clientIp(req);
  const key = `${opts.key}:${ip}`;
  const now = Date.now();
  const existing = buckets.get(key);
  if (!existing || now >= existing.resetAt) {
    buckets.set(key, { count: 1, resetAt: now + opts.windowMs });
    // opportunistic cleanup
    if (buckets.size > 5000) {
      for (const [k, v] of buckets) {
        if (now >= v.resetAt) buckets.delete(k);
      }
    }
    return { allowed: true, remaining: opts.limit - 1, resetInMs: opts.windowMs };
  }
  if (existing.count >= opts.limit) {
    return { allowed: false, remaining: 0, resetInMs: existing.resetAt - now };
  }
  existing.count += 1;
  return { allowed: true, remaining: opts.limit - existing.count, resetInMs: existing.resetAt - now };
}

export function rateLimitHeaders(remaining: number, resetInMs: number): Record<string, string> {
  return {
    "X-RateLimit-Remaining": String(Math.max(0, remaining)),
    "X-RateLimit-Reset": String(Math.ceil(resetInMs / 1000)),
  };
}
