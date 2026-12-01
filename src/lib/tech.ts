import { readBodyCapped, safeFetch } from "./fetch-timeout";

export interface HeaderFinding {
  header: string;
  present: boolean;
  value: string | null;
  severity: "info" | "low" | "medium" | "high";
  recommendation: string;
}

export interface TechResult {
  target: string;
  finalUrl: string;
  redirectChain: string[];
  httpsAvailable: boolean;
  httpStatus: number;
  headers: Record<string, string>;
  server: string | null;
  poweredBy: string | null;
  frameworkIndicators: string[];
  cmsIndicators: string[];
  jsLibraries: string[];
  securityHeaders: HeaderFinding[];
  cookies: string[];
  title: string | null;
  generator: string | null;
  checkedAt: string;
  htmlTruncated: boolean;
}

function detectAll(html: string, headers: Record<string, string>): { frameworks: string[]; cms: string[]; libs: string[]; generator: string | null; title: string | null } {
  const lower = html.toLowerCase();
  const frameworks = new Set<string>();
  const cms = new Set<string>();
  const libs = new Set<string>();

  const has = (...needles: string[]) => needles.some((n) => lower.includes(n));

  // Frameworks
  if (has("__next_data__", "_next/static", "next.js")) frameworks.add("Next.js");
  if (has("data-reactroot", "react-dom", "__react", "react@")) frameworks.add("React");
  if (has("ng-app", "ng-version", "angular", "@angular/")) frameworks.add("Angular");
  if (has("__vue__", "data-v-", "vue.js", "vue@")) frameworks.add("Vue.js");
  if (has("svelte", "__svelte")) frameworks.add("Svelte");
  if (has("nuxt", "__nuxt")) frameworks.add("Nuxt.js");
  if (has("gatsby", "___gatsby")) frameworks.add("Gatsby");
  if (has("django", "csrfmiddlewaretoken")) frameworks.add("Django");
  if (has("rails", "ruby on rails", "csrf-param")) frameworks.add("Ruby on Rails");
  if (has("laravel", "laravel_session")) frameworks.add("Laravel");
  if (has("asp.net", "__viewstate", "__eventvalidation")) frameworks.add("ASP.NET");
  if (has("express", "x-powered-by: express")) frameworks.add("Express.js");
  if (has("flask", "werkzeug")) frameworks.add("Flask");
  if (has("fastapi", "uvicorn")) frameworks.add("FastAPI");
  if (has("spring", "jsessionid")) frameworks.add("Java Spring");
  if (has("php", "phpsessid")) frameworks.add("PHP");

  // CMS
  if (has("wp-content", "wp-includes", "wp-json", "wordpress", "wp-emoji")) cms.add("WordPress");
  if (has("drupal", "/sites/default/", "drupal.settings")) cms.add("Drupal");
  if (has("joomla", "/components/com_", "com_content")) cms.add("Joomla");
  if (has("cdn.shopify.com", "myshopify", "shopify")) cms.add("Shopify");
  if (has("wixstatic", "wix.com", "_wix")) cms.add("Wix");
  if (has("squarespace", "static1.squarespace")) cms.add("Squarespace");
  if (has("ghost-", "/ghost/", "ghost.io")) cms.add("Ghost");
  if (has("webflow", "webflow.io")) cms.add("Webflow");
  if (has("contentful")) cms.add("Contentful");
  if (has("strapi")) cms.add("Strapi");
  if (has("hubspot", "hs-scripts")) cms.add("HubSpot CMS");
  if (has("magento", "mage/cookies")) cms.add("Magento");
  if (has("prestashop")) cms.add("PrestaShop");
  if (has("typo3")) cms.add("TYPO3");

  // JS libs
  if (has("jquery", "jquery-")) libs.add("jQuery");
  if (has("bootstrap", "bootstrap.min")) libs.add("Bootstrap");
  if (has("tailwind", "tailwindcss")) libs.add("Tailwind CSS");
  if (has("lodash", "lodash.min")) libs.add("Lodash");
  if (has("moment.js", "moment.min")) libs.add("Moment.js");
  if (has("axios")) libs.add("Axios");
  if (has("three.js", "three.min")) libs.add("Three.js");
  if (has("d3.js", "d3.min", "d3.v")) libs.add("D3.js");
  if (has("chart.js", "chart.min")) libs.add("Chart.js");
  if (has("gsap")) libs.add("GSAP");
  if (has("alpine", "alpinejs")) libs.add("Alpine.js");
  if (has("htmx")) libs.add("HTMX");
  if (has("cloudflare", "__cf_bm", "cf-ray")) libs.add("Cloudflare (CDN/protection)");

  // generator meta
  let generator: string | null = null;
  const genMatch = html.match(/<meta[^>]+name=["']generator["'][^>]*content=["']([^"']+)["']/i);
  if (genMatch?.[1]) generator = genMatch[1].slice(0, 120);

  let title: string | null = null;
  const titleMatch = html.match(/<title[^>]*>([^<]{1,200})<\/title>/i);
  if (titleMatch?.[1]) title = titleMatch[1].trim().slice(0, 200);

  // Header-based additions
  const server = (headers["server"] ?? "").toLowerCase();
  const powered = (headers["x-powered-by"] ?? "").toLowerCase();
  const via = (headers["via"] ?? "").toLowerCase();
  if (server.includes("cloudflare") || via.includes("cloudflare")) libs.add("Cloudflare (CDN/protection)");
  if (server.includes("nginx")) frameworks.add("Nginx (server)");
  if (server.includes("apache")) frameworks.add("Apache (server)");
  if (powered.includes("express")) frameworks.add("Express.js");
  if (powered.includes("next.js")) frameworks.add("Next.js");
  if (powered.includes("php")) frameworks.add("PHP");

  return {
    frameworks: [...frameworks],
    cms: [...cms],
    libs: [...libs],
    generator,
    title,
  };
}

function analyzeSecurityHeaders(headers: Record<string, string>): HeaderFinding[] {
  const get = (k: string) => headers[k.toLowerCase()] ?? null;
  const defs: Array<{ header: string; severity: HeaderFinding["severity"]; recommendation: string }> = [
    { header: "strict-transport-security", severity: "high", recommendation: "Enable HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains" },
    { header: "content-security-policy", severity: "medium", recommendation: "Define a Content-Security-Policy to mitigate XSS" },
    { header: "x-frame-options", severity: "medium", recommendation: "Set X-Frame-Options: DENY or SAMEORIGIN (or frame-ancestors in CSP)" },
    { header: "x-content-type-options", severity: "low", recommendation: "Set X-Content-Type-Options: nosniff" },
    { header: "referrer-policy", severity: "low", recommendation: "Set Referrer-Policy: strict-origin-when-cross-origin (or stricter)" },
    { header: "permissions-policy", severity: "low", recommendation: "Set Permissions-Policy to restrict browser features" },
    { header: "cross-origin-opener-policy", severity: "low", recommendation: "Consider Cross-Origin-Opener-Policy: same-origin" },
    { header: "cross-origin-resource-policy", severity: "low", recommendation: "Consider Cross-Origin-Resource-Policy where appropriate" },
  ];
  return defs.map((d) => ({
    header: d.header,
    present: get(d.header) !== null,
    value: get(d.header)?.slice(0, 300) ?? null,
    severity: d.severity,
    recommendation: d.recommendation,
  }));
}

export async function detectTechnologies(target: string): Promise<TechResult> {
  const checkedAt = new Date().toISOString();
  let base = target.trim();
  if (!/^https?:\/\//i.test(base)) base = `https://${base}`;
  // SSRF-safe fetch with redirect validation
  let res: Response;
  let finalUrl: string;
  let chain: string[];
  try {
    const r = await safeFetch(
      base,
      {
        headers: {
          "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)",
          Accept: "text/html,application/xhtml+xml",
        },
      },
      { timeoutMs: 15000, maxRedirects: 4 }
    );
    res = r.res;
    finalUrl = r.finalUrl;
    chain = r.chain;
  } catch (e) {
    // If https failed, try http once (also reveals HTTPS unavailability)
    const httpUrl = base.replace(/^https:/i, "http:");
    if (httpUrl !== base) {
      const r = await safeFetch(
        httpUrl,
        {
          headers: {
            "User-Agent": "ReconX/1.0 (defensive OSINT; contact: security@localhost)",
            Accept: "text/html,application/xhtml+xml",
          },
        },
        { timeoutMs: 15000, maxRedirects: 4 }
      );
      res = r.res;
      finalUrl = r.finalUrl;
      chain = r.chain;
    } else {
      throw e;
    }
  }

  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });
  const html = await readBodyCapped(res, 600_000);
  const detected = detectAll(html, headers);

  // HTTPS availability: final URL https OR https probe succeeds
  let httpsAvailable = finalUrl.startsWith("https:");
  if (!httpsAvailable) {
    try {
      const host = new URL(base).hostname;
      const probe = await safeFetch(`https://${host}`, { method: "HEAD", headers: { "User-Agent": "ReconX/1.0" } }, { timeoutMs: 8000, maxRedirects: 1 });
      httpsAvailable = probe.res.status < 500;
      try {
        await probe.res.arrayBuffer();
      } catch {
        /* ignore */
      }
    } catch {
      httpsAvailable = false;
    }
  }

  const cookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const setCookieSingle = res.headers.get("set-cookie");
  const cookieList = cookies.length > 0 ? cookies : setCookieSingle ? [setCookieSingle] : [];

  return {
    target: target.trim(),
    finalUrl,
    redirectChain: chain,
    httpsAvailable,
    httpStatus: res.status,
    headers,
    server: headers["server"] ?? null,
    poweredBy: headers["x-powered-by"] ?? null,
    frameworkIndicators: detected.frameworks,
    cmsIndicators: detected.cms,
    jsLibraries: detected.libs,
    securityHeaders: analyzeSecurityHeaders(headers),
    cookies: cookieList.slice(0, 10).map((c) => c.slice(0, 300)),
    title: detected.title,
    generator: detected.generator,
    checkedAt,
    htmlTruncated: html.length >= 600_000,
  };
}
