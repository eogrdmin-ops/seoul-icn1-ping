// POST /api/execute — signed-request PROXY (no private key on Vercel).
// VM sends {method, path, query, signature, dry_run} signed with Ed25519
// on the VM, wrapped in an HMAC webhook (x-apex-ts / x-apex-sig).
// Env: WEBHOOK_SECRET, BINANCE_API_KEY, EXECUTOR_LIVE.
// Gate: mutating requests (marginType/leverage/order POST/DELETE) forward
// only when EXECUTOR_LIVE=1 AND dry_run!==true. Read-only GET account/order
// forwards for connection verification; it cannot move funds or orders.
import { verifyWebhook, validateProxyRequest, forwardSigned, MUTATING } from "../lib.mjs";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const raw = typeof req.body === "string" ? req.body : JSON.stringify(req.body || {});
  const secret = process.env.WEBHOOK_SECRET || "";
  if (!verifyWebhook(secret, req.headers["x-apex-ts"], raw, req.headers["x-apex-sig"])) {
    return res.status(401).json({ error: "bad webhook signature or stale ts" });
  }
  let r; try { r = JSON.parse(raw); } catch { return res.status(400).json({ error: "bad json" }); }
  const errs = validateProxyRequest(r);
  if (errs.length) return res.status(400).json({ error: "invalid proxy request", errs });

  const method = String(r.method).toUpperCase();
  const key = `${method} ${r.path}`;
  const region = process.env.VERCEL_REGION || "unknown";
  const live = process.env.EXECUTOR_LIVE === "1" && r.dry_run !== true;
  if (MUTATING.has(key) && !live) {
    return res.status(200).json({ dry_run: true, region, intended: { method, path: r.path, query: r.query } });
  }
  const apiKey = process.env.BINANCE_API_KEY || "";
  if (!apiKey) return res.status(500).json({ error: "BINANCE_API_KEY not set; refusing", region });
  try {
    const up = await forwardSigned({ apiKey, method, path: r.path, query: r.query, signature: r.signature });
    return res.status(up.status).json({ region, upstream_status: up.status, body: up.body });
  } catch (e) {
    return res.status(502).json({ error: String(e.message), region });
  }
}
