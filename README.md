# ReconX — Advanced OSINT Reconnaissance Platform

Defensive, authorized-use OSINT platform that collects, analyzes, and visualizes **publicly available information**: DNS, RDAP/WHOIS, Certificate Transparency subdomains, public emails (website harvesting), IP intelligence, lab-only port scanning, TLS inspection, technology fingerprinting, and exposure correlation.

Built with **Next.js (App Router) + PostgreSQL + Drizzle ORM**. The UI is a dark-navy cybersecurity dashboard with neon blue/purple accents, sidebar navigation, live terminal output, Chart.js analytics, and printable reports.

> Safety: active port scanning is restricted to `localhost`, private lab ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) and `AUTHORIZED_SCAN_TARGETS`. Public targets are refused server-side. No brute-force, no login bypass, no mailbox access. SSRF guards block cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, link-local) and validate redirect chains.

## Features

- **Dashboard** — live counters from the database (targets, domains, subdomains, IPs, emails, issues), Chart.js analytics, full-scan runner, terminal output
- **Domain Recon** — DNS-over-HTTPS (Cloudflare + Google fallback) for A/AAAA/MX/NS/TXT/CNAME/SOA/CAA/DMARC + RDAP registrar/dates/status
- **Subdomain Discovery** — `crt.sh` Certificate Transparency + DoH verification (resolves / no-records)
- **Email Intelligence** — harvests emails from the target's own public pages (/, /contact, /about), format + MX validation
- **Phone Number Intelligence** — offline ITU/E.164 numbering metadata via `libphonenumber-js`: country + ISO + calling code, number type (mobile / fixed / toll-free / premium-rate / VoIP / UAN / pager / voicemail), E.164 / international / national / RFC3966 (`tel:`) formats, validity + possibility with a precise reason code, extension, non-geographic detection, possible-country list, country-level geocoding, timezone list with approximate local time, example-number formatting reference, out-of-country dialling format, bulk validation (≤100), and harvesting of numbers published on the target's own public pages (with a region hint derived from the domain's hosting IP). **No subscriber identity lookup, no carrier attribution, no data-broker query, no SMS/voice interaction.**
- **IP Intelligence** — `ipwho.is` geo/ASN/ISP + RDAP registry + DoH PTR reverse DNS
- **Port Scanner** — TCP connect scan with job polling, Stop/Clear, banner grab, service map. Lab-only enforced
- **SSL/TLS Analyzer** — live handshake: issuer/subject/validity/protocol/cipher/chain trust/expiry warnings
- **Technology Detection** — passive HTTP analysis: server, frameworks, CMS, JS libs, security headers, HTTPS check
- **Exposure Analyzer** — correlates signals into Critical→Informational findings with evidence, explanation, remediation
- **Photo Match Across Platforms** (`/photo-match`) — for an attested handle, fetches the **public profile image** from ~22 platforms (via direct avatar endpoints, documented public JSON APIs such as Bluesky/Mastodon/Chess.com/Hugging Face/Keybase, or `og:image` on the profile page), then fingerprints each with **SHA-256, byte size, format, dimensions, average-hash and difference-hash** (sharp). Optionally the operator uploads **their own brand mark** as a reference and gets similarity scoring: 100% = byte-identical file, ≥85% = perceptual match (same artwork resized/recompressed), 60–84% = possible variant, below = different. Purpose: spotting logo reuse, impersonation and inconsistent branding across accounts. **No reverse-image search of the open web, no facial recognition, no person identification, no data-broker or paid lookups, and images are never stored server-side** — only hashes and the public image URL are returned. Attestation required, 5 searches/minute, audited with the operator username.
- **Handle / Username Platform Search** (`/handles`) — checks whether a handle exists across ~48 public platforms (development, social, media, community, payments/identity) for **brand-protection, impersonation/typosquatting detection and authorized account reviews**. Requires an explicit authorized-use attestation, is rate-limited to 6 searches/minute, and every search is written to the audit trail with the operator username. Detection is conservative: a platform is `found` only on a positive signal (real 404-for-absence services, explicit body markers, or a documented public JSON API such as Bluesky); SPA/JS-gated services report `inconclusive` and bot-protected ones report `blocked` — never guessed. No names, bios, photos, follower counts or other personal data are harvested, and no reverse-image or data-broker lookups are performed.
- **Watchlist & Bulk Scanning** — save domains/IPs server-side per operator, select any subset and run a sequential full-scan sweep with live per-target progress, risk scores and CSV/JSON export
- **Scan Comparison** — diff any two stored scans: added/removed subdomains, IP churn, DNS record changes, HTTP header changes, security headers fixed/newly-missing, certificate rotation + expiry delta, findings added vs resolved
- **Data Source Health** — live probe of all seven upstreams (Cloudflare DoH, Google DoH, crt.sh, RDAP, ipwho.is, TLS handshake, outbound HTTP) with real latency, optional 60s auto-refresh
- **Delete Data + Audit Trail** — delete a single server scan, wipe all your own data (scans + watchlist + browser history) behind a typed confirmation, or reset the whole platform; every destructive action is logged with operator, action and detail
- **History** — three tabs: server scans (PostgreSQL), browser localStorage, audit trail; reopen + export + delete
- **Reports** — combine scans into a professional report; export JSON/CSV, print to PDF

- **Operator username everywhere** — a sticky **operator bar** is rendered on every page (all modules) showing the active username with inline edit, a first-run "identify yourself" prompt, and live attribution counters (your scans, platform-wide scans, watched targets). It is also editable in the sidebar. The username is stored in the browser and Sent as `X-ReconX-User` with every scan, persisted in the `scans.username` column, and shown on the dashboard, history, server scan list and reports (`generatedBy` / `scannedBy`)

Every button performs its advertised operation. Errors and unavailable upstreams are surfaced honestly — no fake findings.

## Project Structure

Next.js App Router replaces the classic `frontend/ + backend/` split while preserving separation:

```
src/
  app/
    page.tsx                 # dashboard (/)
    domain/page.tsx          # /domain
    subdomains/page.tsx      # /subdomains
    email/page.tsx           # /email
    ip/page.tsx              # /ip
    handles/page.tsx         # /handles
    photo-match/page.tsx     # /photo-match
    phone/page.tsx           # /phone
    ports/page.tsx           # /ports
    ssl/page.tsx             # /ssl
    technology/page.tsx      # /technology
    exposure/page.tsx        # /exposure
    history/page.tsx         # /history
    reports/page.tsx         # /reports
    api/
      domain/lookup|dns|whois/route.ts
      subdomains/discover|verify/route.ts
      email/search|validate/route.ts
      ip/analyze|rdap|reverse/route.ts
      phone/analyze|discover|validate/route.ts
      ports/scan|stop/route.ts
      ssl/analyze/route.ts
      tech/detect|headers/route.ts
      exposure/analyze/route.ts
      scan/full/route.ts
      scans/route.ts  scans/[id]/route.ts
      stats/route.ts  health/route.ts
    layout.tsx  globals.css
  lib/                       # backend services (controllers+services+utils)
    validate.ts              # target validation, SSRF/DNS-rebinding guards, port policy
    rate-limit.ts            # in-memory sliding-window rate limiting
    fetch-timeout.ts         # timeout + SSRF-safe fetch with redirect validation
    doh.ts                   # DNS-over-HTTPS client
    rdap.ts                  # RDAP + ipwho.is clients
    crtsh.ts                 # Certificate Transparency client
    ssl.ts                   # TLS inspector (node:tls)
    tech.ts                  # HTTP fingerprinting
    ports.ts                 # lab-only TCP scanner + job manager
    email-harvest.ts         # public-page email extraction + MX validation
    phone.ts                 # offline libphonenumber analysis + public-page phone harvesting
    handle-check.ts          # conservative handle-presence checks across public platforms
    photo-search.ts          # public profile-image retrieval + sharp fingerprinting/similarity
    exposure.ts              # finding correlation rules
    scan-store.ts            # Drizzle persistence + dashboard aggregates
    client.ts                # browser helpers (history, CSV/JSON export, api wrappers)
  components/
    Sidebar.tsx  Terminal.tsx
  db/
    index.ts  schema.ts      # scans table
```

Classic-spec mapping: `routes/` → `src/app/api/**/route.ts`, `controllers/services/middleware/utils` → `src/lib/*`, `frontend/*.html` → App Router pages above, `css/style.css` → `src/app/globals.css`, `js/*.js` → colocated page components.

## Setup & Execution

Prerequisites: Node 20+, PostgreSQL 14+.

```bash
# 1. install
npm install

# 2. configure
cp .env.example .env
# edit DATABASE_URL + AUTHORIZED_SCAN_TARGETS

# 3. create database (if needed)
createdb app_db

# 4. apply schema
npx drizzle-kit push

# 5. run
npm run dev      # http://localhost:3000
# production:
npm run build && npm start
```

Healthcheck: `GET /api/health` → `{ "ok": true }`.

## API Reference

All POST routes accept JSON and return `{ ok, data, scanId?, warnings?, error? }`.

| Method | Endpoint | Input | Description |
|---|---|---|---|
| POST | `/api/domain/lookup` | `{ target }` | DNS + RDAP combined |
| POST | `/api/domain/dns` | `{ target }` | DoH records only |
| POST | `/api/domain/whois` | `{ target }` | RDAP only |
| POST | `/api/subdomains/discover` | `{ target }` | CT subdomains |
| POST | `/api/subdomains/verify` | `{ subdomains[] }` | DoH A/AAAA verify (≤200) |
| POST | `/api/email/search` | `{ target }` | website email harvest |
| POST | `/api/email/validate` | `{ emails[] }` | format + MX (≤100) |
| POST | `/api/phone/analyze` | `{ phone, region? }` | offline ITU metadata for one number |
| POST | `/api/phone/discover` | `{ target }` | phone numbers on public pages |
| POST | `/api/phone/validate` | `{ phones[], region? }` | bulk format/validity checks (≤100) |
| POST | `/api/ip/analyze` | `{ ip }` | intel + reverse DNS |
| POST | `/api/ip/rdap` | `{ ip }` | registry data |
| POST | `/api/ip/reverse` | `{ ip }` | PTR only |
| POST | `/api/ports/scan` | `{ target, profile\|ports }` | start lab scan → `{ jobId }` |
| GET | `/api/ports/scan?jobId=` | — | poll job progress/results |
| POST | `/api/ports/stop` | `{ jobId }` | cancel job |
| POST | `/api/ssl/analyze` | `{ target, port? }` | TLS inspection |
| POST | `/api/tech/detect` | `{ target }` | full fingerprint |
| POST | `/api/tech/headers` | `{ target }` | headers + security analysis |
| POST | `/api/exposure/analyze` | `{ target, data? }` | correlated findings |
| POST | `/api/scan/full` | `{ target }` | all passive modules + exposure |
| GET | `/api/scans?limit=` | — | recent scans |
| GET | `/api/scans/:id` | — | single scan result |
| DELETE | `/api/scans/:id?user=` | — | delete one stored scan (owner-checked) |
| POST | `/api/scans/clear` | `{ scope: mine\|all, what: scans\|targets\|all, confirm? }` | bulk deletion; `scope=all` requires `confirm=true` |
| GET | `/api/targets?user=&scope=` | — | list watchlist targets |
| POST | `/api/targets` | `{ name, note? }` | add target (domain/IP validated) |
| DELETE | `/api/targets?id=&user=` | — | remove a saved target |
| POST | `/api/compare` | `{ aId, bId }` | structured diff of two stored scans |
| POST | `/api/handle/search` | `{ handle, platforms?, attest: true }` | handle presence across public platforms (attestation required, 6/min) |
| POST | `/api/photo/search` | `{ handle, reference?, sources?, attest: true }` | public profile-image fingerprints + similarity vs your reference (attestation required, 5/min) |
| GET | `/api/photo/sources` | — | platforms that expose a public profile image |
| GET | `/api/handle/platforms` | — | supported platform catalogue + detection reliability |
| GET | `/api/sources/health` | — | live probe of all upstream data sources |
| GET | `/api/audit?limit=` | — | destructive/data action audit trail |
| GET | `/api/stats` | — | dashboard aggregates (incl. savedTargets, topUsers) |

Rate limits: 5–30 req/min per endpoint per client IP (port scans 10/min, full scans 5/min). Scan caps: 100 ports, 200 subdomain verifications, 100 email validations.

## Testing Checklist (module by module)

- [ ] Dashboard counters increment after real scans (not hardcoded)
- [ ] Domain: `example.com` → registrar/DNS/IPs render; Export JSON/CSV download real data
- [ ] Subdomains: `github.com` → CT list; Verify DNS marks resolves/no-records
- [ ] Email: target with contact page → harvested emails + MX badges
- [ ] Photo Match: supply your own logo as reference + your brand handle → per-platform fingerprints, similarity %, exact-match detection, CSV/JSON export, audit entry
- [ ] Handles: search your own brand handle with the attestation ticked → found/absent/inconclusive/blocked counts, coverage %, CSV/JSON export, audit entry written
- [ ] Phone: `+44 20 7183 8750` → country/type/4 formats/timezones/local time; `020 7183 8750` + region GB parses; `12345` reports TOO_SHORT; Discover on a domain with a contact page lists published numbers
- [ ] IP: `8.8.8.8` → country/AS/ISP + PTR + RDAP handle
- [ ] Ports: `127.0.0.1` quick scan streams progress; Stop cancels; `8.8.8.8` is refused with policy error
- [ ] SSL: `example.com:443` → issuer/validity/protocol; expired hosts warn correctly
- [ ] Tech: `example.com` → server/headers/frameworks; missing headers listed
- [ ] Exposure: any domain → findings with severity/evidence/remediation + risk score
- [ ] History: entries persist across reload; Reopen/Export/Delete work; Clear asks for confirmation
- [ ] Reports: build from history → JSON/CSV download + Print/PDF renders cleanly

## Data Sources (all public, no keys)

- DNS-over-HTTPS: `https://cloudflare-dns.com/dns-query`, `https://dns.google/resolve`
- RDAP: `https://rdap.org/...`, `https://lookup.icann.org/rdap/...`, `https://rdap.verisign.com/...`, `https://rdap.arin.net/...`, `https://rdap.db.ripe.net/...`
- CT: `https://crt.sh/?q=%.domain&output=json`
- IP intel: `https://ipwho.is/<ip>`
- TLS: direct `node:tls` handshake (SNI)
- Phone numbering metadata: `libphonenumber-js` (fully offline, bundled — no network calls, no keys)
- HTTP: direct fetch with SSRF-safe redirect validation

## Security Notes

- Input validation on every route (FQDN / IP / port allowlists)
- Request timeouts (8–25s) and capped response bodies
- SSRF + DNS-rebinding + metadata-endpoint protections on all outbound fetches
- Private-range blocking for public-fetch paths where applicable; inverse allowlist for port scanning
- No secrets in frontend code; no API keys required

## License

For authorized security assessments, education, and defensive use only.

# reconx-osint-reconnaissance-platform
