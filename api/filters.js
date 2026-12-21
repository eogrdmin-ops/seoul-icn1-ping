// GET /api/filters?symbol=XXXUSDT — USD-M futures contract filters
// (LOT_SIZE step, PRICE_FILTER tick, MIN_NOTIONAL) from public
// exchangeInfo, fetched from Seoul because the VM gets fapi 451.
// Public data only: no keys, no account, no orders. Spot proxies banned.
import { parseFuturesFilters } from "../lib.mjs";

export default async (req, res) => {
  const symbol = String((req.query && req.query.symbol) || "");
  if (!/^[A-Z0-9]{5,25}$/.test(symbol)) {
    return res.status(400).json({ error: "bad symbol" });
  }
  const region = process.env.VERCEL_REGION || null;
  try {
    const r = await fetch(
      `https://fapi.binance.com/fapi/v1/exchangeInfo?symbol=${symbol}`,
      { signal: AbortSignal.timeout(10000) });
    const info = await r.json().catch(() => null);
    if (!r.ok || !info) {
      // Propagate 418/429 verbatim: caller must stop, never retry-loop.
      return res.status(r.status || 502).json(
        { error: "exchangeInfo upstream", upstream_status: r.status, region });
    }
    const parsed = parseFuturesFilters(info, symbol);
    if (!parsed) return res.status(502).json({ error: "filters incomplete", symbol, region });
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({ ...parsed, region, source: "fapi exchangeInfo" });
  } catch (e) {
    return res.status(502).json({ error: String(e.message), symbol, region });
  }
};
