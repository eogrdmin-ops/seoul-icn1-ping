import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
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
  // Conditional TP/SL moved to the Algo Order API on 2025-12-09;
  // POST /fapi/v1/order rejects them with -4120.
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

// ---- Deployed-code self-hash (2026-12-20 security gate) ----
// The VM sender hashes its local deploy_repo copies and refuses new
// entries unless the live executor reports identical SHA-256 hashes
// for the exact files that can place/cancel orders. Hashes are
// computed from the deployed files at runtime, never from a committed
// manifest number, so editing code without updating the VM copy (or
// vice versa) fails closed. Exits are never gated on this check.
export const HASHED_FILES = ["lib.mjs", "api/execute.js", "api/ping.js", "api/filters.js"];
let _hashCache = null;
export function codeHashes() {
  if (_hashCache) return _hashCache;
  const file_hashes = {};
  for (const name of HASHED_FILES) {
    try {
      const bytes = readFileSync(new URL("./" + name, import.meta.url));
      file_hashes[name] = createHash("sha256").update(bytes).digest("hex");
    } catch {
      file_hashes[name] = null; // unreadable -> mismatch -> fail closed
    }
  }
  const lines = HASHED_FILES.slice().sort().map((n) => `${n}:${file_hashes[n]}`).join("\n");
  const build_id = createHash("sha256").update(lines).digest("hex");
  _hashCache = { file_hashes, build_id };
  return _hashCache;
}

// ---- Futures symbol filters (public exchangeInfo, parsed server-side) ----
// Spot step/tick proxies are banned: quantity step, price tick and
// minimum notional must come from the USD-M futures contract itself.
export function parseFuturesFilters(info, symbol) {
  const sym = (info && info.symbols || []).find((s) => s.symbol === symbol);
  if (!sym) return null;
  const out = { symbol, status: sym.status || null, step: 0, tick: 0,
                min_notional: 0, min_qty: 0, market_step: 0 };
  for (const f of sym.filters || []) {
    if (f.filterType === "LOT_SIZE") { out.step = Number(f.stepSize); out.min_qty = Number(f.minQty); }
    else if (f.filterType === "MARKET_LOT_SIZE") { out.market_step = Number(f.stepSize); }
    else if (f.filterType === "PRICE_FILTER") { out.tick = Number(f.tickSize); }
    else if (f.filterType === "MIN_NOTIONAL") { out.min_notional = Number(f.notional); }
  }
  if (!(out.step > 0) || !(out.tick > 0) || !(out.min_notional > 0)) return null;
  return out;
}
