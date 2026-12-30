const fs = require('fs');
const path = require('path');
const { GoogleAuth } = require('google-auth-library');

const SERVICE_ACCOUNT = path.join(__dirname, 'firebase-service-account.json');
const MAX_DATA_BYTES = 3400;

function loadCredentials() {
  if (fs.existsSync(SERVICE_ACCOUNT)) {
    return JSON.parse(fs.readFileSync(SERVICE_ACCOUNT, 'utf8'));
  }

  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (raw) return JSON.parse(raw);

  const b64 = process.env.FIREBASE_SERVICE_ACCOUNT_BASE64;
  if (b64) return JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));

  return null;
}

const credentials = loadCredentials();
const PROJECT_ID = credentials?.project_id || process.env.FIREBASE_PROJECT_ID || 'nextlink-74165';
const FCM_URL = `https://fcm.googleapis.com/v1/projects/${PROJECT_ID}/messages:send`;

let authClientPromise = null;

function getAuthClient() {
  if (!authClientPromise) {
    const scope = ['https://www.googleapis.com/auth/firebase.messaging'];
    const auth = credentials
      ? new GoogleAuth({ credentials, scopes: scope })
      : new GoogleAuth({ scopes: scope });
    authClientPromise = auth.getClient();
  }
  return authClientPromise;
}

function stringifyData(data = {}) {
  const out = {};
  for (const [k, v] of Object.entries(data)) {
    if (v === undefined || v === null || v === '') continue;
    const s = String(v);
    if (s === 'undefined' || s === 'null') continue;
    out[k] = s;
  }
  return out;
}

function normalizeTtl(ttl) {
  if (!ttl) return undefined;
  if (typeof ttl === 'number' && Number.isFinite(ttl)) {
    return `${Math.max(1, Math.round(ttl))}s`;
  }
  const s = String(ttl).trim();
  if (/^\d+s$/.test(s)) return s;
  if (/^\d+$/.test(s)) return `${s}s`;
  return undefined;
}

/**
 * Data-only FCM HTTP v1 sender.
 * Data-only keeps delivery inside FCMService in foreground AND background;
 * `notification` payloads would bypass the app when backgrounded.
 */
async function sendData(token, data = {}, options = {}) {
  if (!token || typeof token !== 'string') return { ok: false, error: 'missing token' };

  const client = await getAuthClient();
  const { token: accessToken } = await client.getAccessToken();

  const stringData = stringifyData(data);
  if (stringData.offerSdp && Buffer.byteLength(JSON.stringify(stringData), 'utf8') > MAX_DATA_BYTES) {
    delete stringData.offerSdp;
  }

  const android = { priority: 'HIGH' };
  const ttl = normalizeTtl(options.ttl);
  if (ttl) android.ttl = ttl;
  if (options.collapseKey) android.collapseKey = String(options.collapseKey).slice(0, 64);

  const payload = {
    message: {
      token,
      data: stringData,
      android,
    },
  };

  const res = await fetch(FCM_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });

  const text = await res.text();
  if (!res.ok) {
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : null; } catch (_) {}
    const details = Array.isArray(parsed?.error?.details) ? parsed.error.details : [];
    const detailCode = details
      .map((d) => d && (d.errorCode || d.type))
      .filter(Boolean)
      .join(' ');
    const errText = `${parsed?.error?.message || ''} ${detailCode} ${text}`;
    const unregistered =
      res.status === 404 ||
      /UNREGISTERED|NOT_FOUND|registration token.*not.*valid/i.test(errText);
    const invalidToken = /INVALID_ARGUMENT/.test(errText) && stringData && res.status === 400 &&
      /token/i.test(errText);
    return {
      ok: false,
      status: res.status,
      error: text,
      unregistered,
      invalidToken,
    };
  }
  return { ok: true, result: text ? JSON.parse(text) : null };
}

async function send(token, title, body, data = {}, channel = 'nextlink_messages', options = {}) {
  return sendData(
    token,
    {
      type: 'message',
      channel,
      title,
      body,
      ...data,
    },
    { ttl: '3600s', ...options }
  );
}

/**
 * Rich notification + data FCM HTTP v1 sender for admin campaigns/announcements.
 * Uses `notification` so Android renders it natively when backgrounded/killed on
 * channel `nextlink_messages`, plus stringified `data` (campaignId, deepLink, etc.).
 * Never sends click_action; https:// deep links go on android.notification.link.
 */
async function sendRich(token, payload = {}, options = {}) {
  if (!token || typeof token !== 'string') return { ok: false, error: 'missing token' };
  try {
    const title = String(payload.title || '').slice(0, 200);
    const body = String(payload.body || '').slice(0, 4000);
    const imageUrl = /^https:\/\//i.test(String(payload.imageUrl || '')) ? String(payload.imageUrl) : null;
    const deepLink = /^https:\/\//i.test(String(payload.deepLink || '')) ? String(payload.deepLink) : null;

    const client = await getAuthClient();
    const { token: accessToken } = await client.getAccessToken();

    const stringData = stringifyData({
      type: 'announcement',
      title,
      body,
      campaignId: payload.campaignId || (payload.data && payload.data.campaignId) || '',
      ...(imageUrl ? { imageUrl } : {}),
      ...(deepLink ? { deepLink } : {}),
      ...(payload.data || {}),
    });

    const android = {
      priority: 'HIGH',
      ttl: normalizeTtl(options.ttl) || '86400s',
      notification: {
        channel_id: options.channel || 'nextlink_messages',
        sound: 'default',
        ...(imageUrl ? { image: imageUrl } : {}),
        ...(deepLink ? { link: deepLink } : {}),
      },
    };
    if (options.collapseKey) android.collapseKey = String(options.collapseKey).slice(0, 64);

    const message = {
      token,
      notification: {
        title,
        body,
        ...(imageUrl ? { image: imageUrl } : {}),
      },
      data: stringData,
      android,
    };

    const res = await fetch(FCM_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ message }),
    });

    const text = await res.text();
    if (!res.ok) {
      let parsed = null;
      try { parsed = text ? JSON.parse(text) : null; } catch (_) {}
      const details = Array.isArray(parsed?.error?.details) ? parsed.error.details : [];
      const detailCode = details.map((d) => d && (d.errorCode || d.type)).filter(Boolean).join(' ');
      const errText = `${parsed?.error?.message || ''} ${detailCode} ${text}`;
      const unregistered =
        res.status === 404 ||
        /UNREGISTERED|NOT_FOUND|registration token.*not.*valid/i.test(errText);
      const invalidToken = /INVALID_ARGUMENT/.test(errText) && res.status === 400 && /token/i.test(errText);
      return { ok: false, status: res.status, error: text.slice(0, 500), unregistered, invalidToken };
    }
    let parsedOk = null;
    try { parsedOk = text ? JSON.parse(text) : null; } catch (_) {}
    return { ok: true, result: parsedOk };
  } catch (err) {
    return { ok: false, error: String((err && err.message) || err || 'send_failed').slice(0, 300) };
  }
}

async function sendCallData(token, data = {}, options = {}) {
  return sendData(token, data, { ttl: '45s', ...options });
}

async function sendToTokens(tokens, data, options = {}) {
  const unique = Array.from(new Set((tokens || []).filter((t) => typeof t === 'string' && t)));
  const results = [];
  let okCount = 0;
  let cursor = 0;
  const concurrency = Math.min(8, Math.max(1, unique.length));
  async function worker() {
    while (cursor < unique.length) {
      const idx = cursor++;
      const token = unique[idx];
      try {
        const r = await sendData(token, data, options);
        results.push({ token, ...r });
        if (r.ok) okCount += 1;
      } catch (err) {
        results.push({ token, ok: false, error: err.message });
      }
    }
  }
  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  return { ok: okCount > 0, okCount, failCount: unique.length - okCount, results };
}

module.exports = {
  send,
  sendRich,
  sendCallData,
  sendData,
  sendToTokens,
  serviceAccountExists: !!credentials,
};
