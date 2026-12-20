// Shared logic for APEX QUANT Vercel Seoul (icn1) Binance futures PROXY.
// Security redesign: the Ed25519 private key NEVER leaves the VM.
// The VM signs the Binance query string itself and sends {method, path,
// query, signature}. The Ed25519 signature itself is the authentication:
// Binance rejects any request whose signature does not verify against the
// registered public key, so no webhook secret is needed. This executor only
// attaches the BINANCE_API_KEY header and forwards to fapi.binance.com.
// Even a full Vercel env leak yields no signing key: API key alone cannot
// place orders (every Binance request needs a valid Ed25519 signature).
export const FAPI = "https://fapi.binance.com";

// Exact allowlist. Anything else is refused before any network call.
export const ALLOWED = new Set([
  "GET /fapi/v2/account",
  "POST /fapi/v1/marginType",
  "POST /fapi/v1/leverage",
  "POST /fapi/v1/order",
  "GET /fapi/v1/order",
  "DELETE /fapi/v1/order",
  "POST /fapi/v1/algoOrder",
  "GET /fapi/v1/algoOrder",
  "DELETE /fapi/v1/algoOrder",
  // Read-only full protective-order / position verification (2026-12-20
  // safety gate). GET only: these can never place, cancel, or move funds.
  // Needed to verify browser-entered positions (e.g. VIRTUAL) whose
  // clientAlgoId is unknown, and to detect residual algo orders.
  "GET /fapi/v1/openAlgoOrders",
  "GET /fapi/v1/openOrders",
  "GET /fapi/v2/positionRisk",
]);
export const MUTATING = new Set([
  "POST /fapi/v1/marginType",
  "POST /fapi/v1/leverage",
  "POST /fapi/v1/order",
  "DELETE /fapi/v1/order",
  "POST /fapi/v1/algoOrder",
  "DELETE /fapi/v1/algoOrder",
]);

export function validateProxyRequest(r) {
  const errs = [];
  if (!r || typeof r !== "object") return ["body not object"];
  const method = String(r.method || "").toUpperCase();
  const path = String(r.path || "");
  if (!ALLOWED.has(`${method} ${path}`)) errs.push("method/path not allowlisted");
  const query = String(r.query || "");
  if (!query || query.length > 2000) errs.push("query");
  if (/(^|&)signature=/.test(query)) errs.push("query must not contain signature");
  const params = new URLSearchParams(query);
  const ts = Number(params.get("timestamp") || 0);
  if (!(ts > 0)) errs.push("timestamp missing");
  else if (Math.abs(Date.now() - ts) > 60_000) errs.push("timestamp stale");
  const sig = String(r.signature || "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sig) || sig.length < 80 || sig.length > 120) errs.push("signature format");
  return errs;
}

export async function forwardSigned({ apiKey, method, path, query, signature, fetchImpl = fetch }) {
  const url = `${FAPI}${path}?${query}&signature=${encodeURIComponent(signature)}`;
  const res = await fetchImpl(url, { method, headers: { "X-MBX-APIKEY": apiKey } });
  const text = await res.text();
  let body; try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 500) }; }
  return { status: res.status, body };
}
