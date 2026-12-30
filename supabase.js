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
      aud: 'authenticated',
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

/**
 * Reads PostgREST with service_role first (when available) and caller's bridge
 * JWT as fallback so RLS-protected reads still work on partial configurations.
 */
async function restGet(path, options = {}) {
  const { userJwt, useService = true } = options;
  const candidates = [];
  if (useService) {
    const st = serviceToken();
    if (st) candidates.push(st);
  }
  if (userJwt && !candidates.includes(userJwt)) candidates.push(userJwt);
  if (!candidates.length) return { ok: false, status: 0, data: null };

  let lastStatus = 0;
  for (const token of candidates) {
    try {
      const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
        headers: {
          apikey: SUPABASE_KEY,
          Authorization: `Bearer ${token}`,
        },
      });
      lastStatus = res.status;
      if (res.ok) {
        return { ok: true, status: res.status, data: await res.json() };
      }
      // 400/404 from a missing table/column won't be fixed by switching JWT.
      if (res.status === 400 || res.status === 404) break;
    } catch (_) {}
  }
  return { ok: false, status: lastStatus, data: null };
}

/**
 * Strictly caller-JWT PostgREST read so RLS verifies membership/permission.
 */
async function restGetAsUser(path, userJwt) {
  if (!userJwt) return { ok: false, status: 401, data: null };
  try {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${userJwt}`,
      },
    });
    if (!res.ok) return { ok: false, status: res.status, data: null };
    return { ok: true, status: res.status, data: await res.json() };
  } catch (err) {
    return { ok: false, status: 0, data: null };
  }
}

async function restWriteAsService(method, path, body) {
  const st = serviceToken();
  if (!st) return false;
  try {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
      method,
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${st}`,
        'Content-Type': 'application/json',
        Prefer: 'return=minimal',
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    return res.ok;
  } catch (_) {
    return false;
  }
}

function safeUuidList(ids) {
  return Array.from(
    new Set(
      (ids || [])
        .filter((id) => typeof id === 'string')
        .map((id) => id.trim())
        .filter((id) =>
          /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(id)
        )
    )
  );
}

async function getProfile(id, userJwt) {
  if (!id) return null;
  const r = await restGet(
    `profiles?select=id,username,full_name,avatar_url,fcm_token&id=eq.${encodeURIComponent(id)}`,
    { userJwt }
  );
  if (!r.ok || !Array.isArray(r.data)) return null;
  return r.data[0] || null;
}

async function getProfiles(ids, userJwt) {
  const list = safeUuidList(ids);
  const map = new Map();
  for (let i = 0; i < list.length; i += 50) {
    const slice = list.slice(i, i + 50);
    const r = await restGet(
      `profiles?select=id,username,full_name,avatar_url&id=in.(${slice.map(encodeURIComponent).join(',')})`,
      { userJwt }
    );
    if (r.ok && Array.isArray(r.data)) {
      for (const p of r.data) map.set(p.id, p);
    }
  }
  return map;
}

async function getFcmTokens(userId, userJwt) {
  if (!userId) return [];
  const tokens = [];
  const tRes = await restGet(
    `user_fcm_tokens?user_id=eq.${encodeURIComponent(userId)}&select=token&order=updated_at.desc&limit=10`,
    { userJwt }
  );
  if (tRes.ok && Array.isArray(tRes.data)) {
    for (const row of tRes.data) {
      if (row && typeof row.token === 'string' && row.token.trim()) tokens.push(row.token.trim());
    }
  }
  const profile = await getProfile(userId, userJwt);
  if (profile && typeof profile.fcm_token === 'string' && profile.fcm_token.trim()) {
    tokens.push(profile.fcm_token.trim());
  }
  return Array.from(new Set(tokens)).slice(0, 10);
}

async function getFcmTokensMany(userIds, userJwt) {
  const list = safeUuidList(userIds).slice(0, 200);
  const entries = await Promise.all(list.map(async (id) => [id, await getFcmTokens(id, userJwt)]));
  return new Map(entries);
}

/**
 * Returns Map<userId, Array<{ token, deviceId }>> so fan-out can target or
 * exclude a specific device while keeping legacy profiles.fcm_token fallback.
 */
async function getFcmTargetsMany(userIds, userJwt) {
  const list = safeUuidList(userIds).slice(0, 200);
  const map = new Map(list.map((id) => [id, []]));
  const seenByUser = new Map(list.map((id) => [id, new Set()]));

  const addTarget = (uid, token, deviceId) => {
    if (!map.has(uid) || typeof token !== 'string' || !token.trim()) return;
    const cleanToken = token.trim();
    const seen = seenByUser.get(uid);
    if (seen.has(cleanToken)) return;
    seen.add(cleanToken);
    map.get(uid).push({
      token: cleanToken,
      deviceId: typeof deviceId === 'string' && deviceId.trim() ? deviceId.trim() : null,
    });
  };

  for (let i = 0; i < list.length; i += 50) {
    const slice = list.slice(i, i + 50);
    const inList = slice.map(encodeURIComponent).join(',');
    let r = await restGet(
      `user_fcm_tokens?user_id=in.(${inList})&select=user_id,token,device_id&order=updated_at.desc&limit=1000`,
      { userJwt }
    );
    if (!r.ok) {
      r = await restGet(
        `user_fcm_tokens?user_id=in.(${inList})&select=user_id,token&order=updated_at.desc&limit=1000`,
        { userJwt }
      );
    }
    if (r.ok && Array.isArray(r.data)) {
      for (const row of r.data) {
        if (row && row.user_id) addTarget(row.user_id, row.token, row.device_id);
      }
    }

    const pRes = await restGet(
      `profiles?id=in.(${inList})&select=id,fcm_token`,
      { userJwt }
    );
    if (pRes.ok && Array.isArray(pRes.data)) {
      for (const row of pRes.data) {
        if (row && row.id) addTarget(row.id, row.fcm_token, null);
      }
    }
  }
  return map;
}

async function rpcAsUser(fnName, body, userJwt) {
  if (!fnName || !userJwt) return { ok: false, status: 401, data: null };
  try {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${encodeURIComponent(fnName)}`, {
      method: 'POST',
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${userJwt}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body || {}),
    });
    let data = null;
    try { data = await res.json(); } catch (_) {}
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: null, error: err && err.message };
  }
}

/**
 * Calls a Postgres RPC with the bridge service_role JWT (vanish sweeper etc.).
 * Returns { ok:false, status:0 } when SUPABASE_JWT_SECRET is not configured.
 */
async function rpcAsService(fnName, body) {
  if (!fnName) return { ok: false, status: 401, data: null };
  const st = serviceToken();
  if (!st) return { ok: false, status: 0, data: null, error: 'no_service_token' };
  try {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${encodeURIComponent(fnName)}`, {
      method: 'POST',
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${st}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body || {}),
    });
    let data = null;
    try { data = await res.json(); } catch (_) {}
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: null, error: err && err.message };
  }
}

async function getBlockedUserIds(senderId, recipientIds) {
  const recipients = safeUuidList(recipientIds);
  if (!senderId || !recipients.length || !serviceToken()) return new Set();
  const r = await restGet(
    `blocked_users?blocked_id=eq.${encodeURIComponent(senderId)}&blocker_id=in.(${recipients.join(',')})&select=blocker_id`,
    { useService: true }
  );
  if (!r.ok || !Array.isArray(r.data)) return new Set();
  return new Set(r.data.map((row) => row.blocker_id).filter(Boolean));
}

async function deleteInvalidToken(token) {
  if (!token) return;
  const encoded = encodeURIComponent(token);
  await Promise.allSettled([
    restWriteAsService('DELETE', `user_fcm_tokens?token=eq.${encoded}`),
    restWriteAsService('PATCH', `profiles?fcm_token=eq.${encoded}`, { fcm_token: null }),
  ]);
}

module.exports = {
  getProfile,
  getProfiles,
  getFcmTokens,
  getFcmTokensMany,
  getFcmTargetsMany,
  getBlockedUserIds,
  deleteInvalidToken,
  restGet,
  restGetAsUser,
  rpcAsUser,
  rpcAsService,
  restWriteAsService,
  serviceToken,
  SUPABASE_URL,
  SUPABASE_KEY,
};
