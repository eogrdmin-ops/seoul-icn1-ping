// Shared logic for APEX QUANT Vercel Seoul (icn1) Binance futures executor.
// Ed25519 self-generated key: Binance allows trading permission without IP
// restriction for self-generated keys; withdrawals stay OFF (mandatory IP
// restriction would be required to enable them, we never do).
import crypto from "node:crypto";

export const FAPI = "https://fapi.binance.com";

export function hmacHex(secret, msg) {
  return crypto.createHmac("sha256", secret).update(msg).digest("hex");
}

export function verifyWebhook(secret, ts, rawBody, sigHex, nowMs = Date.now()) {
  if (!secret || !ts || !sigHex) return false;
  if (Math.abs(nowMs - Number(ts)) > 60_000) return false;
  const expect = hmacHex(secret, `${ts}.${rawBody}`);
  const a = Buffer.from(expect), b = Buffer.from(String(sigHex));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function signEd25519(privatePem, queryString) {
  const key = crypto.createPrivateKey(privatePem);
  return crypto.sign(null, Buffer.from(queryString), key).toString("base64");
}

export function floorToStep(qty, step) {
  if (!(step > 0)) return qty;
  const n = Math.floor(qty / step + 1e-9);
  const decimals = Math.max(0, Math.ceil(-Math.log10(step)));
  return Number((n * step).toFixed(Math.min(decimals + 2, 12)));
}

export function roundToTick(price, tick) {
  if (!(tick > 0)) return price;
  const n = Math.round(price / tick);
  const decimals = Math.max(0, Math.ceil(-Math.log10(tick)));
  return Number((n * tick).toFixed(Math.min(decimals + 2, 12)));
}

export function planOrder({ balance, marginFrac, leverage, price, direction, slPct, tpPct, stepSize, tickSize }) {
  const notional = balance * marginFrac * leverage;
  const qty = floorToStep(notional / price, stepSize);
  const tpRaw = direction === "long" ? price * (1 + tpPct / 100) : price * (1 - tpPct / 100);
  const slRaw = direction === "long" ? price * (1 - slPct / 100) : price * (1 + slPct / 100);
  return {
    notional, qty,
    tp: roundToTick(tpRaw, tickSize),
    sl: roundToTick(slRaw, tickSize),
    entrySide: direction === "long" ? "BUY" : "SELL",
    closeSide: direction === "long" ? "SELL" : "BUY",
  };
}

export function validateSignal(s, nowMs = Date.now()) {
  const errs = [];
  if (!s || typeof s !== "object") return ["body not object"];
  if (!/^[A-Z0-9]{2,20}USDT$/.test(s.symbol || "")) errs.push("symbol");
  if (!["long", "short"].includes(s.direction)) errs.push("direction");
  if (![5, 10].includes(Number(s.leverage))) errs.push("leverage must be 5 or 10");
  if (!(Number(s.margin_frac) > 0 && Number(s.margin_frac) <= 0.5)) errs.push("margin_frac <=0.5");
  if (!(Number(s.sl_pct) > 0 && Number(s.sl_pct) <= 10)) errs.push("sl_pct");
  if (!(Number(s.tp_pct) > 0 && Number(s.tp_pct) <= 20)) errs.push("tp_pct");
  if (!s.signal_id || String(s.signal_id).length > 36) errs.push("signal_id");
  const age = nowMs - Number(s.issued_at_ms || 0);
  if (!(age >= -60_000 && age <= 600_000)) errs.push("signal stale >600s");
  return errs;
}

export async function binanceSigned({ apiKey, privatePem, method, path, params = {}, fetchImpl = fetch }) {
  const p = { ...params, timestamp: Date.now(), recvWindow: 5000 };
  const qs = new URLSearchParams(Object.entries(p).map(([k, v]) => [k, String(v)])).toString();
  const signature = signEd25519(privatePem, qs);
  const url = `${FAPI}${path}?${qs}&signature=${encodeURIComponent(signature)}`;
  const res = await fetchImpl(url, { method, headers: { "X-MBX-APIKEY": apiKey } });
  const text = await res.text();
  let body; try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 200) }; }
  if (!res.ok) {
    const e = new Error(`binance ${res.status} ${body.code ?? ""} ${body.msg ?? ""}`.trim());
    e.status = res.status; e.body = body; throw e;
  }
  return body;
}

export async function binancePublic(path, fetchImpl = fetch) {
  const res = await fetchImpl(`${FAPI}${path}`);
  const text = await res.text();
  let body; try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 200) }; }
  if (!res.ok) {
    const e = new Error(`binance public ${res.status} ${body.code ?? ""} ${body.msg ?? ""}`.trim());
    e.status = res.status; e.body = body; throw e;
  }
  return body;
}

export function filtersFor(exchangeInfo, symbol) {
  const s = (exchangeInfo.symbols || []).find((x) => x.symbol === symbol);
  if (!s) throw new Error(`symbol not in exchangeInfo: ${symbol}`);
  const f = Object.fromEntries((s.filters || []).map((x) => [x.filterType, x]));
  return {
    stepSize: Number(f.LOT_SIZE?.stepSize || 0),
    minQty: Number(f.LOT_SIZE?.minQty || 0),
    tickSize: Number(f.PRICE_FILTER?.tickSize || 0),
    minNotional: Number(f.MIN_NOTIONAL?.notional || f.NOTIONAL?.minNotional || 5),
  };
}
