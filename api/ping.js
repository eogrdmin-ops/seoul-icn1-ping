module.exports = async (req, res) => {
  const startedAt = Date.now();
  const target = 'https://fapi.binance.com/fapi/v1/ping';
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
      latencyMs: Date.now() - startedAt,
      region: process.env.VERCEL_REGION || null,
      body: body.slice(0, 500),
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    res.setHeader('Cache-Control', 'no-store');
    res.status(502).json({
      ok: false,
      target,
      error: String(error && error.message ? error.message : error),
      latencyMs: Date.now() - startedAt,
      region: process.env.VERCEL_REGION || null,
      timestamp: new Date().toISOString(),
    });
  }
};
