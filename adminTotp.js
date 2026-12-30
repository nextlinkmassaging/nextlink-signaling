'use strict';

const crypto = require('crypto');

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const DEFAULT_STEP = 30;
const DEFAULT_DIGITS = 6;

function base32Encode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += B32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32Decode(input) {
  const clean = String(input || '').toUpperCase().replace(/\s+/g, '').replace(/=+$/g, '');
  if (!clean || !/^[A-Z2-7]+$/.test(clean)) {
    throw new Error('invalid_base32_secret');
  }
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('invalid_base32_secret');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateSecret(byteLength = 20) {
  const len = Number.isInteger(byteLength) && byteLength >= 10 && byteLength <= 64 ? byteLength : 20;
  return base32Encode(crypto.randomBytes(len));
}

function hotp(secret, counter, digits = DEFAULT_DIGITS) {
  const key = base32Decode(secret);
  const msg = Buffer.alloc(8);
  const big = typeof counter === 'bigint' ? counter : BigInt(counter);
  if (big < 0n) throw new Error('negative_counter');
  msg.writeBigUInt64BE(big);
  const digest = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, '0');
}

function totpCode(secret, options = {}) {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const step = Number.isInteger(options.step) && options.step > 0 ? options.step : DEFAULT_STEP;
  const digits = Number.isInteger(options.digits) && options.digits >= 6 && options.digits <= 8 ? options.digits : DEFAULT_DIGITS;
  const offset = Number.isInteger(options.counterOffset) ? options.counterOffset : 0;
  const counter = Math.floor(nowMs / 1000 / step) + offset;
  if (counter < 0) return '';
  return hotp(secret, counter, digits);
}

function verifyTotp(code, secret, options = {}) {
  const cleanCode = String(code == null ? '' : code).replace(/\s+/g, '');
  const digits = Number.isInteger(options.digits) && options.digits >= 6 && options.digits <= 8 ? options.digits : DEFAULT_DIGITS;
  if (!new RegExp(`^\\d{${digits}}$`).test(cleanCode)) return false;
  if (!secret || typeof secret !== 'string') return false;
  const window = Number.isInteger(options.window) && options.window >= 0 && options.window <= 10 ? options.window : 1;
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();

  let matched = false;
  try {
    for (let delta = -window; delta <= window; delta += 1) {
      const expected = totpCode(secret, {
        nowMs,
        step: options.step,
        digits,
        counterOffset: delta,
      });
      if (!expected || expected.length !== cleanCode.length) continue;
      const eq = crypto.timingSafeEqual(Buffer.from(expected, 'utf8'), Buffer.from(cleanCode, 'utf8'));
      if (eq) matched = true;
    }
  } catch (_) {
    return false;
  }
  return matched;
}

function otpauthUrl(options = {}) {
  const secret = String(options.secret || '').toUpperCase();
  const issuer = String(options.issuer || 'NextLink Admin');
  const account = String(options.account || 'admin');
  const label = encodeURIComponent(`${issuer}:${account}`);
  const query = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: '6',
    period: String(DEFAULT_STEP),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}

function b64url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function signTicket(userId, secret, ttlMs = 12 * 60 * 60 * 1000) {
  if (!secret || typeof secret !== 'string') throw new Error('ticket_secret_not_configured');
  const uid = String(userId || '').trim().toLowerCase();
  if (!uid) throw new Error('ticket_subject_required');
  const now = Date.now();
  const payload = b64url(JSON.stringify({
    sub: uid,
    iat: now,
    exp: now + (Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : 12 * 60 * 60 * 1000),
    typ: 'admin2fa',
  }));
  const sig = b64url(crypto.createHmac('sha256', secret).update(payload).digest());
  return `${payload}.${sig}`;
}

function verifyTicket(ticket, userId, secret, nowMs = Date.now()) {
  if (!ticket || typeof ticket !== 'string' || !secret || typeof secret !== 'string') return false;
  const parts = ticket.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return false;
  try {
    const expected = b64url(crypto.createHmac('sha256', secret).update(parts[0]).digest());
    const a = Buffer.from(parts[1], 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const uid = String(userId || '').trim().toLowerCase();
    if (!uid || payload.sub !== uid || payload.typ !== 'admin2fa') return false;
    if (!Number.isFinite(payload.exp) || payload.exp <= nowMs) return false;
    return true;
  } catch (_) {
    return false;
  }
}

module.exports = {
  base32Encode,
  base32Decode,
  generateSecret,
  hotp,
  totpCode,
  verifyTotp,
  otpauthUrl,
  signTicket,
  verifyTicket,
};
