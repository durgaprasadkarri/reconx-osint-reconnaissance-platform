/** Extracts the operator username from the request header (set by the browser client). */
export function userFromReq(req: Request): string {
  const raw = req.headers.get("x-reconx-user") ?? "";
  const clean = raw.trim().replace(/[^a-zA-Z0-9._@ -]/g, "").slice(0, 40);
  return clean || "anonymous";
}
