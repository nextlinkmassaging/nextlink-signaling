const fs = require('fs');
const path = require('path');
const { GoogleAuth } = require('google-auth-library');

const SERVICE_ACCOUNT = path.join(__dirname, 'firebase-service-account.json');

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

async function send(token, title, body, data = {}, channel = 'nextlink_messages') {
  if (!token) return { ok: false, error: 'missing token' };

  const client = await getAuthClient();
  const { token: accessToken } = await client.getAccessToken();

  // Data-only message: a `notification` payload would be rendered by Google
  // Play services in background (skipping FCMService and its chat extras), and
  // `click_action: OPEN_CHAT` has no matching manifest intent-filter.
  const payload = {
    message: {
      token,
      data: Object.fromEntries(
        Object.entries({
          type: 'message',
          channel,
          title,
          body,
          ...data,
        }).map(([k, v]) => [k, String(v ?? '')])
      ),
      android: {
        priority: 'HIGH',
      },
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
  if (!res.ok) return { ok: false, status: res.status, error: text };
  return { ok: true, result: text ? JSON.parse(text) : null };
}

async function sendCallData(token, data = {}) {
  if (!token) return { ok: false, error: 'missing token' };

  const client = await getAuthClient();
  const { token: accessToken } = await client.getAccessToken();

  const payload = {
    message: {
      token,
      data: Object.fromEntries(
        Object.entries(data).map(([k, v]) => [k, String(v)])
      ),
      android: {
        priority: 'HIGH',
        ttl: '45s',
      },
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
  if (!res.ok) return { ok: false, status: res.status, error: text };
  return { ok: true, result: text ? JSON.parse(text) : null };
}

module.exports = { send, sendCallData, serviceAccountExists: !!credentials };
