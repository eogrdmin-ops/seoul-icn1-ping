// GET /api/ping — region + fapi reachability + deployed-code identity.
// No auth, no keys, no orders. file_hashes/build_id let the VM sender
// refuse new entries when the deployed executor differs from its local
// source copy (fail-closed; exits are never gated on this).
import { ALLOWED, codeHashes } from "../lib.mjs";

export default async (req, res) => {
  const startedAt = Date.now();
  const target = 'https://fapi.binance.com/fapi/v1/ping';
  const { file_hashes, build_id } = codeHashes();
  const identity = {
    build_id,
    file_hashes,
    allowed_routes: [...ALLOWED].sort(),
    region: process.env.VERCEL_REGION || null,
  };
  try {
    const response = await fetch(target, {
      headers: { 'user-agent': 'seoul-icn1-ping/1.0' },
      signal: AbortSignal.timeout(10000),
    });
    const body = await response.text();
    res.setHeader('Cache-Control', 'no-store');
    res.status(response.ok ? 200 : 502).json({
      ok: response.ok,
      target,
      status: response.status,
      fapi_status: response.status,
      latencyMs: Date.now() - startedAt,
      ...identity,
      body: body.slice(0, 500),
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    res.setHeader('Cache-Control', 'no-store');
    res.status(502).json({
      ok: false,
      target,
      fapi_status: 0,
      error: String(error && error.message ? error.message : error),
      latencyMs: Date.now() - startedAt,
      ...identity,
      timestamp: new Date().toISOString(),
    });
  }
};
