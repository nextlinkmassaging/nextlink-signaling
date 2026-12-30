'use strict';

/**
 * In-memory moderation cache + Supabase RPC bridge (bans, suspensions, feature
 * restrictions, and session revocations).
 *
 * Sync helpers (isKnownBanned, isSuspended, isRestricted, isSessionRevoked) never
 * do network I/O and always apply local expiry first so temporary bans lift on
 * time even before the next database sweep.
 *
 * checkUser(userId) keeps its legacy Promise<boolean> (banned-only) contract for
 * /auth and register; checkFull(userId) returns the full enforcement state.
 * Unknown users fail open on transient RPC errors; locally active restrictions
 * are never cleared by a failed network call.
 */

const FEATURE_KEYS = ['messaging', 'calling', 'stories', 'groups', 'orders'];

function normalizeFeature(feature) {
  const f = String(feature || '').trim().toLowerCase();
  if (f === 'story') return 'stories';
  if (f === 'group') return 'groups';
  if (f === 'order' || f === 'store' || f === 'membership') return 'orders';
  return f;
}

function isMissingSqlRpc(r) {
  if (!r) return false;
  const code = r.data && typeof r.data.code === 'string' ? r.data.code : '';
  const msg =
    (r.data && typeof r.data.message === 'string' ? r.data.message : '') ||
    (typeof r.error === 'string' ? r.error : '');
  if (['PGRST202', 'PGRST203', 'PGRST205', '42P01', '42703'].includes(code)) return true;
  const lower = msg.toLowerCase();
  return (
    lower.includes('could not find the function') ||
    lower.includes('could not find the table') ||
    lower.includes('schema cache') ||
    (lower.includes('column') && lower.includes('does not exist')) ||
    (lower.includes('relation') && lower.includes('does not exist'))
  );
}

function toMs(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value < 1e11 ? Math.round(value * 1000) : Math.round(value);
  }
  if (typeof value === 'string') {
    const s = value.trim();
    if (!s) return null;
    if (/^\d+(\.\d+)?$/.test(s)) return toMs(Number(s));
    const parsed = Date.parse(s);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function cleanRestrictions(input) {
  const out = {};
  if (Array.isArray(input)) {
    for (const item of input) {
      const k = normalizeFeature(item);
      if (FEATURE_KEYS.includes(k)) out[k] = true;
    }
    return out;
  }
  if (input && typeof input === 'object') {
    for (const [rawKey, val] of Object.entries(input)) {
      const k = normalizeFeature(rawKey);
      if (FEATURE_KEYS.includes(k) && (val === true || val === 'true')) out[k] = true;
    }
  }
  return out;
}

function emptyState() {
  return {
    banned: false,
    suspended: false,
    restrictions: {},
    banExpiresAt: null,
    suspensionExpiresAt: null,
    restrictionExpiresAt: null,
    sessionsRevokedAt: null,
    banType: null,
    reason: null,
    fetchedAt: 0,
    expiresAt: 0,
    localOverrideUntil: 0,
  };
}

function cloneState(entry) {
  return {
    banned: Boolean(entry.banned),
    suspended: Boolean(entry.suspended),
    restrictions: Object.assign({}, entry.restrictions || {}),
    banExpiresAt: entry.banExpiresAt ?? null,
    suspensionExpiresAt: entry.suspensionExpiresAt ?? null,
    restrictionExpiresAt: entry.restrictionExpiresAt ?? null,
    sessionsRevokedAt: entry.sessionsRevokedAt ?? null,
    banType: entry.banType || null,
    reason: entry.reason || null,
    fetchedAt: entry.fetchedAt || 0,
    expiresAt: entry.expiresAt || 0,
    localOverrideUntil: entry.localOverrideUntil || 0,
  };
}

function applyPartialState(prev, obj, now, ttlMs, isLocalOverride) {
  const next = prev ? cloneState(prev) : emptyState();
  const has = (k) => Object.prototype.hasOwnProperty.call(obj, k);

  if (has('banned')) next.banned = Boolean(obj.banned);
  else if (has('is_banned')) next.banned = Boolean(obj.is_banned);
  else if (has('status') && obj.status === 'banned') next.banned = true;

  if (has('suspended')) next.suspended = Boolean(obj.suspended);
  else if (has('account_status')) next.suspended = obj.account_status === 'suspended';
  else if (has('status') && obj.status === 'suspended') next.suspended = true;

  if (has('restrictions')) next.restrictions = cleanRestrictions(obj.restrictions);

  if (has('ban_expires_at')) next.banExpiresAt = toMs(obj.ban_expires_at);
  else if (has('banExpiresAt')) next.banExpiresAt = toMs(obj.banExpiresAt);

  if (has('suspension_expires_at')) next.suspensionExpiresAt = toMs(obj.suspension_expires_at);
  else if (has('suspensionExpiresAt')) next.suspensionExpiresAt = toMs(obj.suspensionExpiresAt);

  if (has('restriction_expires_at')) next.restrictionExpiresAt = toMs(obj.restriction_expires_at);
  else if (has('restrictionExpiresAt')) next.restrictionExpiresAt = toMs(obj.restrictionExpiresAt);

  if (has('sessions_revoked_at')) next.sessionsRevokedAt = toMs(obj.sessions_revoked_at);
  else if (has('sessionsRevokedAt')) next.sessionsRevokedAt = toMs(obj.sessionsRevokedAt);

  if (has('ban_type')) next.banType = obj.ban_type || null;
  if (has('ban_reason')) next.reason = obj.ban_reason || null;
  else if (has('reason')) next.reason = obj.reason || null;

  next.fetchedAt = now;
  next.expiresAt = now + ttlMs;
  if (isLocalOverride) next.localOverrideUntil = now + 15_000;
  return pruneState(next, now);
}

function pruneState(entry, now) {
  const t = Number.isFinite(now) ? now : Date.now();
  if (entry.banExpiresAt !== null && entry.banExpiresAt <= t) {
    entry.banned = false;
    entry.banExpiresAt = null;
  }
  if (entry.suspensionExpiresAt !== null && entry.suspensionExpiresAt <= t) {
    entry.suspended = false;
    entry.suspensionExpiresAt = null;
  }
  if (entry.restrictionExpiresAt !== null && entry.restrictionExpiresAt <= t) {
    entry.restrictions = {};
    entry.restrictionExpiresAt = null;
  }
  if (!entry.banned) {
    entry.banExpiresAt = entry.banExpiresAt && entry.banExpiresAt > t ? entry.banExpiresAt : null;
  }
  entry.restrictions = cleanRestrictions(entry.restrictions);
  return entry;
}

function createBanGuard(options = {}) {
  const supabaseApi = options.supabaseApi || require('./supabase');
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const ttlMs = Number.isFinite(options.ttlMs) ? options.ttlMs : 20_000;
  const maxCache = Number.isFinite(options.maxCache) ? options.maxCache : 10_000;

  const cache = new Map();
  let bannedSnapshot = new Set();
  let sqlReady = null;
  let lastError = null;

  function normalizeId(userId) {
    return typeof userId === 'string' ? userId.trim().toLowerCase() : '';
  }

  function syncSnapshotKey(key, entry) {
    if (entry && entry.banned) bannedSnapshot.add(key);
    else bannedSnapshot.delete(key);
  }

  function evictOverflow() {
    if (cache.size <= maxCache) return;
    const now = Date.now();
    for (const [k, v] of cache) {
      if (cache.size <= maxCache) break;
      const pruned = pruneState(v, now);
      if (!pruned.banned && !pruned.suspended && Object.keys(pruned.restrictions).length === 0) {
        cache.delete(k);
        bannedSnapshot.delete(k);
      }
    }
  }

  function getActiveEntry(userId) {
    const key = normalizeId(userId);
    if (!key) return null;
    const hit = cache.get(key);
    if (!hit) return null;
    pruneState(hit, Date.now());
    syncSnapshotKey(key, hit);
    return hit;
  }

  function isKnownBanned(userId) {
    const entry = getActiveEntry(userId);
    return Boolean(entry && entry.banned);
  }

  function isSuspended(userId) {
    const entry = getActiveEntry(userId);
    return Boolean(entry && entry.suspended);
  }

  function isRestricted(userId, feature) {
    const entry = getActiveEntry(userId);
    if (!entry) return false;
    const f = normalizeFeature(feature);
    return Boolean(f && entry.restrictions && entry.restrictions[f] === true);
  }

  function isSessionRevoked(userId, iatSec) {
    const entry = getActiveEntry(userId);
    if (!entry || entry.sessionsRevokedAt === null || entry.sessionsRevokedAt === undefined) return false;
    const iat = Number(iatSec);
    if (!Number.isFinite(iat) || iat <= 0) return true;
    return entry.sessionsRevokedAt > iat * 1000 + 1000;
  }

  function getLocalState(userId) {
    const key = normalizeId(userId);
    if (!key) return null;
    const hit = cache.get(key);
    return hit ? cloneState(pruneState(hit, Date.now())) : null;
  }

  function setLocalState(userId, obj, opts = {}) {
    const key = normalizeId(userId);
    if (!key || !obj || typeof obj !== 'object') return;
    const now = Date.now();
    const prev = cache.get(key);
    const merged = applyPartialState(prev, obj, now, ttlMs, opts.localOverride !== false);
    cache.set(key, merged);
    syncSnapshotKey(key, merged);
    evictOverflow();
  }

  function setLocal(userId, banned, reason, expiresAt) {
    const payload = { banned: Boolean(banned), is_banned: Boolean(banned) };
    if (reason !== undefined) payload.ban_reason = reason;
    if (expiresAt !== undefined) payload.ban_expires_at = expiresAt;
    setLocalState(userId, payload);
  }

  async function fetchEnforcement(key) {
    const r = await supabaseApi.rpcAsService('get_user_enforcement', { p_user_id: key });
    if (r && r.ok) {
      sqlReady = true;
      lastError = null;
      const now = Date.now();
      const prev = cache.get(key);
      if (r.data && typeof r.data === 'object') {
        const merged = applyPartialState(prev, r.data, now, ttlMs, false);
        cache.set(key, merged);
        syncSnapshotKey(key, merged);
        evictOverflow();
        return merged;
      }
      // null data: profile row not found — cache negative briefly, keep local session revocations.
      const neg = prev ? cloneState(prev) : emptyState();
      neg.banned = false;
      neg.suspended = false;
      neg.restrictions = {};
      neg.banExpiresAt = null;
      neg.suspensionExpiresAt = null;
      neg.restrictionExpiresAt = null;
      neg.fetchedAt = now;
      neg.expiresAt = now + Math.min(ttlMs, 5000);
      cache.set(key, neg);
      syncSnapshotKey(key, neg);
      return neg;
    }

    if (isMissingSqlRpc(r)) {
      // Fallback for databases that only have is_user_banned installed.
      try {
        const r2 = await supabaseApi.rpcAsService('is_user_banned', { p_user_id: key });
        if (r2 && r2.ok && typeof r2.data === 'boolean') {
          sqlReady = true;
          lastError = null;
          const now = Date.now();
          const prev = cache.get(key);
          const merged = applyPartialState(prev, { banned: r2.data }, now, ttlMs, false);
          cache.set(key, merged);
          syncSnapshotKey(key, merged);
          return merged;
        }
      } catch (fallbackErr) {
        logger('banGuard fallback is_user_banned error', fallbackErr && fallbackErr.message);
      }
      sqlReady = false;
      logger('banGuard: moderation SQL not installed yet');
      const err = new Error('moderation_sql_missing');
      err.missingSql = true;
      throw err;
    }

    lastError = (r && r.data && (r.data.message || r.data.code)) || (r && r.error) || 'rpc_failed';
    const err = new Error(String(lastError).slice(0, 200));
    err.status = (r && r.status) || 0;
    throw err;
  }

  async function checkFull(userId, opts = {}) {
    const key = normalizeId(userId);
    const now = Date.now();
    if (!key) return cloneState(emptyState());
    const hit = cache.get(key);
    if (hit) pruneState(hit, now);
    if (!opts.force && hit && hit.expiresAt > now) return cloneState(hit);

    try {
      const state = await fetchEnforcement(key);
      return cloneState(state);
    } catch (err) {
      if (!err || !err.missingSql) {
        logger('banGuard checkFull failed for user (fail-open keeping local state)', err && err.message);
      }
      // Fail-open for unknown users; keep already-known local active state.
      if (hit) {
        syncSnapshotKey(key, hit);
        return cloneState(hit);
      }
      return cloneState(emptyState());
    }
  }

  async function checkUser(userId, opts = {}) {
    const st = await checkFull(userId, opts);
    return Boolean(st && st.banned);
  }

  async function refreshAllBanned() {
    try {
      const snap = await supabaseApi.rpcAsService('admin_moderation_snapshot', { p_limit: 50000 });
      if (snap && snap.ok && Array.isArray(snap.data)) {
        const now = Date.now();
        const nextCache = new Map();
        const nextBanned = new Set();
        for (const item of snap.data) {
          const idRaw = typeof item === 'string' ? item : (item && (item.user_id || item.id));
          const key = normalizeId(idRaw);
          if (!key) continue;
          const payload = typeof item === 'string' ? { banned: true, is_banned: true } : item;
          const merged = applyPartialState(nextCache.get(key), payload, now, ttlMs, false);
          merged.localOverrideUntil = 0;
          nextCache.set(key, merged);
          if (merged.banned) nextBanned.add(key);
        }
        // Preserve fresh local writes from this instance to avoid clobbering in-flight mutations.
        for (const [k, v] of cache) {
          if (!nextCache.has(k) && v.localOverrideUntil > now) {
            pruneState(v, now);
            nextCache.set(k, cloneState(v));
            if (v.banned) nextBanned.add(k);
          }
        }
        for (const k of Array.from(cache.keys())) {
          if (!nextCache.has(k)) cache.delete(k);
        }
        for (const [k, v] of nextCache) cache.set(k, v);
        bannedSnapshot = nextBanned;
        sqlReady = true;
        lastError = null;
        return { ok: true, count: nextBanned.size, full: true, tracked: nextCache.size };
      }

      const r = await supabaseApi.rpcAsService('admin_banned_user_ids', {});
      if (r && r.ok && Array.isArray(r.data)) {
        const now = Date.now();
        const ids = new Set(
          r.data
            .map((id) => normalizeId(typeof id === 'string' ? id : (id && (id.user_id || id.id))))
            .filter(Boolean)
        );
        for (const oldId of bannedSnapshot) {
          if (!ids.has(oldId)) {
            const prev = cache.get(oldId);
            if (prev && prev.localOverrideUntil <= now) {
              prev.banned = false;
              prev.banExpiresAt = null;
              prev.expiresAt = now;
            }
          }
        }
        for (const id of ids) {
          setLocalState(id, { banned: true, is_banned: true }, { localOverride: false });
        }
        bannedSnapshot = ids;
        sqlReady = true;
        lastError = null;
        return { ok: true, count: ids.size, full: false };
      }

      if (isMissingSqlRpc(r)) sqlReady = false;
      const errMsg =
        (r && r.data && (r.data.message || r.data.code)) || (r && r.error) || 'refresh_failed';
      lastError = errMsg;
      return {
        ok: false,
        missingSql: isMissingSqlRpc(r),
        status: (r && r.status) || 0,
        error: String(errMsg).slice(0, 200),
      };
    } catch (err) {
      logger('banGuard refreshAllBanned error', err && err.message);
      return { ok: false, error: (err && err.message) || 'refresh_error' };
    }
  }

  function getStatus() {
    return {
      sqlReady,
      cachedUsers: cache.size,
      knownBannedCount: bannedSnapshot.size,
      lastError,
    };
  }

  return {
    isKnownBanned,
    isSuspended,
    isRestricted,
    isSessionRevoked,
    getLocalState,
    checkUser,
    checkFull,
    setLocal,
    setLocalState,
    refreshAllBanned,
    getStatus,
    _isMissingSqlRpc: isMissingSqlRpc,
  };
}

module.exports = {
  createBanGuard,
  isMissingSqlRpc,
};
