'use strict';

/**
 * Authenticated ICE configuration endpoint. TURN credentials come only from
 * Render env (TURN_URLS / TURN_USERNAME / TURN_CREDENTIAL), are cached in
 * memory for a short time, and are never logged or persisted by the service.
 */

const DEFAULT_STUN_URLS = Object.freeze([
  'stun:stun.l.google.com:19302',
  'stun:stun1.l.google.com:19302',
]);

const URL_SCHEME_RE = /^(stun|stuns|turn|turns):[^\s,]+$/i;
const MAX_ICE_URLS = 12;

function parseUrlList(raw) {
  if (typeof raw !== 'string') return [];
  const seen = new Set();
  const out = [];
  for (const part of raw.split(/[\s,]+/)) {
    const url = part.trim();
    if (!url || url.length > 512) continue;
    if (!URL_SCHEME_RE.test(url)) continue;
    const key = url.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(url);
    if (out.length >= MAX_ICE_URLS) break;
  }
  return out;
}

function cleanScalar(value) {
  if (typeof value !== 'string') return '';
  // Reject control characters / newlines that could corrupt JSON or logs.
  if (/[\u0000-\u001f\u007f]/.test(value)) return '';
  return value.trim().slice(0, 512);
}

function createIceServerApi(options = {}) {
  const env = options.env || process.env;
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const nowFn = options.nowFn || (() => Date.now());
  const cacheTtlMs = Number.isFinite(options.cacheTtlMs) ? options.cacheTtlMs : 5 * 60_000;
  let cached = null;
  let expiresAt = 0;

  function buildConfig() {
    const custom = parseUrlList(env.TURN_URLS || '');
    const stunUrls = [];
    const turnUrls = [];
    for (const url of custom) {
      if (/^turns?:/i.test(url)) turnUrls.push(url);
      else stunUrls.push(url);
    }
    const username = cleanScalar(env.TURN_USERNAME || '');
    const credential = cleanScalar(env.TURN_CREDENTIAL || '');
    const turnReady = turnUrls.length > 0 && username.length > 0 && credential.length > 0;

    const allStun = Array.from(new Set([...DEFAULT_STUN_URLS, ...stunUrls])).slice(0, MAX_ICE_URLS);
    const iceServers = [{ urls: allStun }];
    if (turnReady) {
      iceServers.push({ urls: turnUrls, username, credential });
    }
    return {
      iceServers,
      ttlSeconds: Math.max(30, Math.floor(cacheTtlMs / 1000)),
      turnAvailable: turnReady,
      stunOnly: !turnReady,
    };
  }

  function getConfig() {
    const now = nowFn();
    if (cached && now < expiresAt) return cached;
    const config = buildConfig();
    cached = config;
    expiresAt = now + cacheTtlMs;
    logger('ice-servers config', 'servers', config.iceServers.length, 'turn', config.turnAvailable);
    return config;
  }

  function reset() {
    cached = null;
    expiresAt = 0;
  }

  async function handleHttp(req, res, pathname, deps = {}) {
    if (pathname !== '/ice-servers') return false;
    const sendJson = deps.sendJson;
    if (req.method !== 'GET') {
      if (res && typeof res.setHeader === 'function') res.setHeader('Allow', 'GET');
      sendJson(res, 405, { ok: false, error: 'method_not_allowed' });
      return true;
    }
    const authInfo = typeof deps.requireAuthUser === 'function' ? deps.requireAuthUser(req, res) : null;
    if (!authInfo) return true;
    const config = getConfig();
    if (res && typeof res.setHeader === 'function') {
      res.setHeader('Cache-Control', 'private, max-age=60');
    }
    sendJson(res, 200, {
      ok: true,
      iceServers: config.iceServers,
      ttlSeconds: config.ttlSeconds,
      turnAvailable: config.turnAvailable,
    });
    return true;
  }

  return { handleHttp, getConfig, reset };
}

module.exports = {
  DEFAULT_STUN_URLS,
  parseUrlList,
  createIceServerApi,
};
