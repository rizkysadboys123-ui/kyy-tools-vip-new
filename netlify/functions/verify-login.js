const crypto = require('crypto');

const COOKIE_NAME = 'kyy_vip_session';
const SESSION_SECONDS = 12 * 60 * 60;

function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function validSession(event, secret) {
  const header = event.headers.cookie || event.headers.Cookie || '';
  const item = header.split(';').map(v => v.trim()).find(v => v.startsWith(COOKIE_NAME + '='));
  if (!item) return false;
  const token = decodeURIComponent(item.slice(COOKIE_NAME.length + 1));
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, signature] = parts;
  if (!safeEqual(sign(payload, secret), signature)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return Number.isFinite(data.exp) && data.exp > Math.floor(Date.now() / 1000);
  } catch (_) { return false; }
}

exports.handler = async (event) => {
  const password = process.env.KYY_VIP_PASSWORD;
  const secret = process.env.KYY_SESSION_SECRET;
  const headers = {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  };
  if (!password || !secret) {
    return { statusCode: 503, headers, body: JSON.stringify({ ok: false, message: 'Login belum dikonfigurasi oleh admin.' }) };
  }
  if (event.httpMethod === 'GET') {
    const ok = validSession(event, secret);
    return { statusCode: ok ? 200 : 401, headers, body: JSON.stringify({ ok }) };
  }
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, headers: { ...headers, Allow: 'GET, POST' }, body: JSON.stringify({ ok: false }) };
  }
  let body;
  try { body = JSON.parse(event.body || '{}'); } catch (_) { body = {}; }
  if (typeof body.password !== 'string' || !safeEqual(body.password, password)) {
    return { statusCode: 401, headers, body: JSON.stringify({ ok: false, message: 'Password salah. Coba lagi.' }) };
  }
  const payload = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })).toString('base64url');
  const token = payload + '.' + sign(payload, secret);
  return {
    statusCode: 200,
    headers: {
      ...headers,
      'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${SESSION_SECONDS}; HttpOnly; Secure; SameSite=Strict`
    },
    body: JSON.stringify({ ok: true })
  };
};
