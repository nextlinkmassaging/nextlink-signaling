const fs = require('fs');
const path = require('path');
const { GoogleAuth } = require('google-auth-library');

const SERVICE_ACCOUNT = path.join(__dirname, 'firebase-service-account.json');
const PROJECT_ID = 'nextlink-74165';
const FCM_URL = `https://fcm.googleapis.com/v1/projects/${PROJECT_ID}/messages:send`;

let authClientPromise = null;

function getAuthClient() {
  if (!authClientPromise) {
    const auth = new GoogleAuth({
      keyFile: SERVICE_ACCOUNT,
      scopes: ['https://www.googleapis.com/auth/firebase.messaging'],
    });
    authClientPromise = auth.getClient();
  }
  return authClientPromise;
}

async function send(token, title, body, data = {}, channel = 'nextlink_messages') {
  if (!token) return { ok: false, error: 'missing token' };

  const client = await getAuthClient();
  const { token: accessToken } = await client.getAccessToken();

  const payload = {
    message: {
      token,
      notification: { title, body },
      data: Object.fromEntries(
        Object.entries(data).map(([k, v]) => [k, String(v)])
      ),
      android: {
        priority: 'HIGH',
        notification: {
          channel_id: channel,
          sound: channel === 'nextlink_calls' ? undefined : 'default',
          click_action: 'OPEN_CHAT',
        },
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

module.exports = { send, serviceAccountExists: fs.existsSync(SERVICE_ACCOUNT) };
