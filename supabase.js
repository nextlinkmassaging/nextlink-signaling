const crypto = require('crypto');

const SUPABASE_URL = process.env.SUPABASE_URL || 'https://ftybkpynirvitzwtmmbt.supabase.co';
const SUPABASE_KEY =
  process.env.SUPABASE_KEY || 'sb_publishable_UyOidxH5eRqRJJz-WRAkPg_tHybZC0O';
const JWT_SECRET = process.env.SUPABASE_JWT_SECRET || '';

let cachedToken = null;
let cachedUntil = 0;

function base64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function serviceToken() {
  if (!JWT_SECRET) return null;

  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && now < cachedUntil - 120) return cachedToken;

  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64url(
    JSON.stringify({
      role: 'service_role',
      iss: 'nextlink-bridge',
      iat: now,
      exp: now + 3600,
    })
  );
  const data = `${header}.${payload}`;
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(data)
    .digest('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  cachedToken = `${data}.${signature}`;
  cachedUntil = now + 3600;
  return cachedToken;
}

async function getProfile(id) {
  if (!id) return null;
  const token = serviceToken();
  if (!token) return null;

  const url = `${SUPABASE_URL}/rest/v1/profiles?select=id,username,full_name,fcm_token&id=eq.${encodeURIComponent(id)}`;
  const res = await fetch(url, {
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${token}`,
    },
  });

  if (!res.ok) {
    throw new Error(`profile lookup ${id} failed: ${res.status}`);
  }

  const rows = await res.json();
  return rows[0] || null;
}

module.exports = { getProfile, serviceToken };
