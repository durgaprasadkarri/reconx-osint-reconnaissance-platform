import tls from "node:tls";
import { assertSafeOutboundHost } from "./validate";

export interface SslCertInfo {
  subject: Record<string, string>;
  subjectCN: string | null;
  issuer: Record<string, string>;
  issuerCN: string | null;
  issuerO: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysUntilExpiry: number | null;
  serialNumber: string | null;
  fingerprint256: string | null;
  san: string[];
  ca: boolean;
}

export interface SslResult {
  host: string;
  port: number;
  sni: string;
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  cert: SslCertInfo | null;
  chainLength: number;
  status: "valid" | "expired" | "not_yet_valid" | "expiring_soon" | "untrusted" | "error";
  warnings: string[];
  checkedAt: string;
}

function parseName(str: string): Record<string, string> {
  const out: Record<string, string> = {};
  // format: CN=example.com\nO=Org\n...
  for (const line of str.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return out;
}

export async function inspectTls(host: string, port = 443, timeoutMs = 12000): Promise<SslResult> {
  const hostname = host.trim().toLowerCase();
  await assertSafeOutboundHost(hostname);
  const checkedAt = new Date().toISOString();

  return new Promise((resolve) => {
    const warnings: string[] = [];
    let settled = false;
    const finish = (r: SslResult) => {
      if (!settled) {
        settled = true;
        resolve(r);
      }
    };

    let socket: tls.TLSSocket;
    try {
      socket = tls.connect(
        {
          host: hostname,
          port,
          servername: hostname,
          rejectUnauthorized: false,
          timeout: timeoutMs,
        },
        () => {
          try {
            const protocol = socket.getProtocol() ?? null;
            const cipherObj = socket.getCipher();
            const cipher = cipherObj ? `${cipherObj.name} (${cipherObj.version})` : null;
            const authorized = socket.authorized;
            const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const peer = socket.getPeerCertificate(true) as any;
            const chain = socket.getPeerCertificate(false);

            if (!peer || Object.keys(peer).length === 0) {
              try {
                socket.destroy();
              } catch {
                /* ignore */
              }
              finish({
                host: hostname,
                port,
                sni: hostname,
                protocol,
                cipher,
                authorized,
                authorizationError,
                cert: null,
                chainLength: 0,
                status: "error",
                warnings: ["No certificate presented by server"],
                checkedAt,
              });
              return;
            }

            const validTo = peer.valid_to ? new Date(peer.valid_to) : null;
            const validFrom = peer.valid_from ? new Date(peer.valid_from) : null;
            const now = new Date();
            let daysUntilExpiry: number | null = null;
            if (validTo) {
              daysUntilExpiry = Math.floor((validTo.getTime() - now.getTime()) / 86400000);
            }

            let status: SslResult["status"] = "valid";
            if (validTo && now > validTo) {
              status = "expired";
              warnings.push(`Certificate EXPIRED on ${peer.valid_to}`);
            } else if (validFrom && now < validFrom) {
              status = "not_yet_valid";
              warnings.push(`Certificate not valid until ${peer.valid_from}`);
            } else if (daysUntilExpiry !== null && daysUntilExpiry <= 14) {
              status = "expiring_soon";
              warnings.push(`Certificate expires in ${daysUntilExpiry} day(s) — renew immediately`);
            } else if (daysUntilExpiry !== null && daysUntilExpiry <= 30) {
              status = "expiring_soon";
              warnings.push(`Certificate expires in ${daysUntilExpiry} days`);
            } else if (daysUntilExpiry !== null && daysUntilExpiry <= 90) {
              warnings.push(`Certificate expires in ${daysUntilExpiry} days (plan renewal)`);
            }
            if (!authorized && authorizationError) {
              if (status === "valid") status = "untrusted";
              warnings.push(`Chain trust issue: ${authorizationError}`);
            }
            if (protocol && (protocol === "TLSv1" || protocol === "TLSv1.1" || protocol === "SSLv3")) {
              warnings.push(`Weak protocol negotiated: ${protocol}`);
            }

            const subject = typeof peer.subject === "string" ? parseName(peer.subject) : {};
            const issuer = typeof peer.issuer === "string" ? parseName(peer.issuer) : {};
            // peer.subject may already be object in newer node
            const subjObj: Record<string, string> =
              peer.subject && typeof peer.subject === "object" ? flattenObj(peer.subject) : subject;
            const issObj: Record<string, string> =
              peer.issuer && typeof peer.issuer === "object" ? flattenObj(peer.issuer) : issuer;

            const sanRaw: string = peer.subjectaltname ?? "";
            const san = sanRaw
              .split(",")
              .map((s: string) => s.trim().replace(/^DNS:/, ""))
              .filter(Boolean);

            const cert: SslCertInfo = {
              subject: subjObj,
              subjectCN: subjObj.CN ?? peer.subject?.CN ?? null,
              issuer: issObj,
              issuerCN: issObj.CN ?? peer.issuer?.CN ?? null,
              issuerO: issObj.O ?? peer.issuer?.O ?? null,
              validFrom: peer.valid_from ?? null,
              validTo: peer.valid_to ?? null,
              daysUntilExpiry,
              serialNumber: peer.serialNumber ?? null,
              fingerprint256: peer.fingerprint256 ?? null,
              san,
              ca: Boolean(peer.ca),
            };

            let chainLength = 1;
            try {
              // chain is single cert; walk issuerCertificate chain
              let cur = peer;
              const seen = new Set<string>();
              while (cur && cur.issuerCertificate && cur.issuerCertificate !== cur) {
                const fp = cur.issuerCertificate.fingerprint256;
                if (!fp || seen.has(fp)) break;
                seen.add(fp);
                chainLength += 1;
                cur = cur.issuerCertificate;
                if (chainLength > 10) break;
              }
              if (chain && typeof chain === "object") {
                // noop, keeps TS happy
              }
            } catch {
              /* ignore */
            }

            try {
              socket.destroy();
            } catch {
              /* ignore */
            }
            finish({
              host: hostname,
              port,
              sni: hostname,
              protocol,
              cipher,
              authorized,
              authorizationError,
              cert,
              chainLength,
              status,
              warnings,
              checkedAt,
            });
          } catch (e) {
            try {
              socket.destroy();
            } catch {
              /* ignore */
            }
            finish({
              host: hostname,
              port,
              sni: hostname,
              protocol: null,
              cipher: null,
              authorized: false,
              authorizationError: null,
              cert: null,
              chainLength: 0,
              status: "error",
              warnings: [(e as Error).message],
              checkedAt,
            });
          }
        }
      );
    } catch (e) {
      finish({
        host: hostname,
        port,
        sni: hostname,
        protocol: null,
        cipher: null,
        authorized: false,
        authorizationError: null,
        cert: null,
        chainLength: 0,
        status: "error",
        warnings: [(e as Error).message],
        checkedAt,
      });
      return;
    }

    const onError = (err: Error) => {
      finish({
        host: hostname,
        port,
        sni: hostname,
        protocol: null,
        cipher: null,
        authorized: false,
        authorizationError: null,
        cert: null,
        chainLength: 0,
        status: "error",
        warnings: [`TLS connection failed: ${err.message}`],
        checkedAt,
      });
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
    };
    socket.once("error", onError);
    socket.setTimeout(timeoutMs, () => {
      onError(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
    });
  });
}

function flattenObj(o: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(o)) {
    if (typeof v === "string") out[k] = v;
    else if (v != null) out[k] = String(v);
  }
  return out;
}
