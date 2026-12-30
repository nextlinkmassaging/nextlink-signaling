const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const admin = require('firebase-admin');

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

if (credentials && !admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(credentials),
    projectId: credentials.project_id,
  });
}

const JWT_SECRET = process.env.SUPABASE_JWT_SECRET || '';
const TTL_SECONDS = 3600;

function base64url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

/**
 * Same derivation as Session.supabaseId() on Android:
 * UUID v3 (MD5) of "nextlink:<firebase uid>".
 */
function supabaseIdFromFirebaseUid(firebaseUid) {
  const digest = crypto.createHash('md5').update(`nextlink:${firebaseUid}`, 'utf8').digest();

  digest[6] = (digest[6] & 0x0f) | 0x30;
  digest[8] = (digest[8] & 0x3f) | 0x80;

  const hex = digest.toString('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join('-');
}

function signSupabaseJwt(firebaseUid) {
  if (!JWT_SECRET) throw new Error('SUPABASE_JWT_SECRET not configured');

  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64url(
    JSON.stringify({
      sub: supabaseIdFromFirebaseUid(firebaseUid),
      role: 'authenticated',
      aud: 'authenticated',
      iat: now,
      exp: now + TTL_SECONDS,
      iss: 'nextlink-bridge',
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

  return `${data}.${signature}`;
}

function verifyToken(token) {
  if (!JWT_SECRET || !token) return null;

  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const data = `${parts[0]}.${parts[1]}`;
  const expected = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(data)
    .digest('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  const provided = parts[2];
  if (provided.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected))) return null;

  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    if (!payload.sub || payload.iss !== 'nextlink-bridge') return null;
    if (payload.exp && payload.exp < now) return null;
    if (payload.role !== 'authenticated') return null;
    return payload;
  } catch (_) {
    return null;
  }
}

function bearerTokenString(req) {
  const header = (req && req.headers && req.headers.authorization) || '';
  if (!header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

function bearerRaw(req) {
  const token = bearerTokenString(req);
  if (!token) return null;
  return verifyToken(token) ? token : null;
}

function bearer(req) {
  const token = bearerTokenString(req);
  return token ? verifyToken(token) : null;
}

async function exchange(idToken) {
  if (!idToken || typeof idToken !== 'string') {
    throw new Error('missing idToken');
  }
  if (!admin.apps.length) {
    throw new Error('firebase admin not configured');
  }

  const decoded = await admin.auth().verifyIdToken(idToken, true);
  const token = signSupabaseJwt(decoded.uid);

  return {
    token,
    uid: decoded.uid,
    supabaseId: supabaseIdFromFirebaseUid(decoded.uid),
    expiresIn: TTL_SECONDS,
  };
}

module.exports = {
  exchange,
  signSupabaseJwt,
  supabaseIdFromFirebaseUid,
  verifyToken,
  bearer,
  bearerRaw,
};
