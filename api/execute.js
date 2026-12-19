// POST /api/execute — HMAC-authenticated webhook from the VM scanner.
// Env (Vercel project secrets, never in repo):
//   WEBHOOK_SECRET, BINANCE_API_KEY, BINANCE_ED25519_PRIVATE_KEY (PEM, \n escaped ok)
//   EXECUTOR_LIVE=1 required for real orders; anything else = dry-run.
import { verifyWebhook, validateSignal, planOrder, filtersFor, binanceSigned, binancePublic } from "../lib.mjs";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const raw = typeof req.body === "string" ? req.body : JSON.stringify(req.body || {});
  const secret = process.env.WEBHOOK_SECRET || "";
  if (!verifyWebhook(secret, req.headers["x-apex-ts"], raw, req.headers["x-apex-sig"])) {
    return res.status(401).json({ error: "bad webhook signature or stale ts" });
  }
  let s; try { s = JSON.parse(raw); } catch { return res.status(400).json({ error: "bad json" }); }
  const errs = validateSignal(s);
  if (errs.length) return res.status(400).json({ error: "invalid signal", errs });

  const live = process.env.EXECUTOR_LIVE === "1" && s.dry_run !== true;
  const apiKey = process.env.BINANCE_API_KEY || "";
  const privatePem = (process.env.BINANCE_ED25519_PRIVATE_KEY || "").replace(/\\n/g, "\n");
  const region = process.env.VERCEL_REGION || "unknown";
  try {
    // Public checks first: proves fapi is not 451 from this region.
    const info = await binancePublic(`/fapi/v1/exchangeInfo`);
    const filters = filtersFor(info, s.symbol);
    const ticker = await binancePublic(`/fapi/v1/ticker/price?symbol=${s.symbol}`);
    const price = Number(ticker.price);

    let balance = Number(s.balance_hint_usdt || 0);
    if (live) {
      if (!apiKey || !privatePem) return res.status(500).json({ error: "live without keys; refusing" });
      const acct = await binanceSigned({ apiKey, privatePem, method: "GET", path: "/fapi/v2/account" });
      const open = (acct.positions || []).filter((p) => Number(p.positionAmt) !== 0);
      if (open.length) return res.status(409).json({ error: "position already open", symbols: open.map((p) => p.symbol) });
      balance = Number(acct.availableBalance || 0);
    }
    if (!(balance > 0)) return res.status(400).json({ error: "no balance" });

    const plan = planOrder({
      balance, marginFrac: Number(s.margin_frac), leverage: Number(s.leverage),
      price, direction: s.direction, slPct: Number(s.sl_pct), tpPct: Number(s.tp_pct),
      stepSize: filters.stepSize, tickSize: filters.tickSize,
    });
    if (plan.qty < filters.minQty || plan.qty * price < filters.minNotional) {
      return res.status(400).json({ error: "below min qty/notional", plan, filters });
    }
    const intended = {
      region, symbol: s.symbol, direction: s.direction, leverage: Number(s.leverage),
      price, qty: plan.qty, notional: plan.notional, tp: plan.tp, sl: plan.sl,
      clientOrderId: String(s.signal_id).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 36),
    };
    if (!live) return res.status(200).json({ dry_run: true, intended });

    const signed = (method, path, params) => binanceSigned({ apiKey, privatePem, method, path, params });
    try { await signed("POST", "/fapi/v1/marginType", { symbol: s.symbol, marginType: "ISOLATED" }); }
    catch (e) { if (e.body?.code !== -4046) throw e; } // -4046: already isolated
    await signed("POST", "/fapi/v1/leverage", { symbol: s.symbol, leverage: Number(s.leverage) });
    const entry = await signed("POST", "/fapi/v1/order", {
      symbol: s.symbol, side: plan.entrySide, type: "MARKET",
      quantity: String(plan.qty), newClientOrderId: intended.clientOrderId,
    });
    try {
      const tp = await signed("POST", "/fapi/v1/order", {
        symbol: s.symbol, side: plan.closeSide, type: "TAKE_PROFIT_MARKET",
        stopPrice: String(plan.tp), closePosition: "true",
      });
      const sl = await signed("POST", "/fapi/v1/order", {
        symbol: s.symbol, side: plan.closeSide, type: "STOP_MARKET",
        stopPrice: String(plan.sl), closePosition: "true",
      });
      return res.status(200).json({ dry_run: false, intended, entry, tp, sl });
    } catch (e) {
      // TP/SL failed: emergency close, never leave an unprotected position.
      let emergency = null;
      try {
        emergency = await signed("POST", "/fapi/v1/order", {
          symbol: s.symbol, side: plan.closeSide, type: "MARKET",
          quantity: String(plan.qty), reduceOnly: "true",
        });
      } catch (e2) { emergency = { error: String(e2.message) }; }
      return res.status(502).json({ error: "TP/SL failed, emergency close attempted", detail: String(e.message), emergency });
    }
  } catch (e) {
    return res.status(e.status === 451 ? 451 : 502).json({ error: String(e.message), region });
  }
}
