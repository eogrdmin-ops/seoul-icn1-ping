// POST /api/execute — signed-request PROXY (no private key on Vercel).
// VM sends {method, path, query, signature, dry_run} signed with Ed25519
// on the VM. The signature itself is the authentication (Binance verifies
// it); executor checks allowlist + timestamp freshness + signature format.
// Env: BINANCE_API_KEY, EXECUTOR_LIVE.
// Gate: mutating requests (marginType/leverage/order POST/DELETE) forward
// only when EXECUTOR_LIVE=1 AND dry_run!==true. Read-only GET account/order
// forwards for connection verification; it cannot move funds or orders.
import { validateProxyRequest, forwardSigned, MUTATING, codeHashes } from "../lib.mjs";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const raw = typeof req.body === "string" ? req.body : JSON.stringify(req.body || {});
  let r; try { r = JSON.parse(raw); } catch { return res.status(400).json({ error: "bad json" }); }
  const errs = validateProxyRequest(r);
  if (errs.length) return res.status(400).json({ error: "invalid proxy request", errs });

  const method = String(r.method).toUpperCase();
  const key = `${method} ${r.path}`;
  const region = process.env.VERCEL_REGION || "unknown";
  const live = process.env.EXECUTOR_LIVE === "1" && r.dry_run !== true;
  if (MUTATING.has(key) && !live) {
    return res.status(200).json({ dry_run: true, region, build_id: codeHashes().build_id, intended: { method, path: r.path, query: r.query } });
  }
  const apiKey = process.env.BINANCE_API_KEY || "";
  if (!apiKey) return res.status(500).json({ error: "BINANCE_API_KEY not set; refusing", region });
  try {
    const up = await forwardSigned({ apiKey, method, path: r.path, query: r.query, signature: r.signature });
    return res.status(up.status).json({ region, build_id: codeHashes().build_id, upstream_status: up.status, body: up.body });
  } catch (e) {
    return res.status(502).json({ error: String(e.message), region });
  }
}
