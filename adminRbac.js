'use strict';

const crypto = require('crypto');
const { parseAdminEnvIds } = require('./proRoutes');
const { verifyTicket } = require('./adminTotp');
const { isMissingSqlRpc } = require('./banGuard');

const ROLES = ['OWNER', 'SUPER_ADMIN', 'ADMIN', 'MODERATOR', 'SUPPORT'];

const ALL_PERMISSIONS = [
  'dashboard.view',
  'users.view',
  'users.edit',
  'users.ban.temp',
  'users.ban.perm',
  'users.suspend',
  'users.restrict',
  'users.unban',
  'appeals.view',
  'appeals.review',
  'badges.view',
  'badges.manage',
  'store.view',
  'store.manage',
  'memberships.view',
  'memberships.manage',
  'payments.view',
  'payments.review',
  'reports.view',
  'reports.manage',
  'groups.view',
  'groups.manage',
  'notifications.view',
  'notifications.send',
  'admins.view',
  'admins.manage',
  'analytics.view',
  'audit.view',
  'settings.view',
  'settings.manage',
];

const MODERATOR_PERMISSIONS = [
  'dashboard.view',
  'users.view',
  'users.ban.temp',
  'users.suspend',
  'users.restrict',
  'users.unban',
  'appeals.view',
  'appeals.review',
  'reports.view',
  'reports.manage',
  'groups.view',
  'groups.manage',
  'badges.view',
  'payments.view',
  'analytics.view',
  'settings.view',
];

const SUPPORT_PERMISSIONS = [
  'dashboard.view',
  'users.view',
  'badges.view',
  'memberships.view',
  'payments.view',
  'appeals.view',
  'analytics.view',
  'settings.view',
];

const ROLE_PERMISSIONS = {
  OWNER: ALL_PERMISSIONS.slice(),
  SUPER_ADMIN: ALL_PERMISSIONS.filter((p) => !['admins.manage', 'settings.manage'].includes(p)),
  ADMIN: ALL_PERMISSIONS.filter((p) => !['users.ban.perm', 'admins.manage', 'settings.manage'].includes(p)),
  MODERATOR: MODERATOR_PERMISSIONS.slice(),
  SUPPORT: SUPPORT_PERMISSIONS.slice(),
};

const BAN_REASON_PRESETS = [
  'Spam',
  'Harassment',
  'Fake Account',
  'Scamming',
  'Impersonation',
  'Inappropriate Content',
  'Hate Speech',
  'Platform Abuse',
  'Security Violation',
  'Terms of Service Violation',
  'Other',
];

const BAN_TYPES = [
  'temporary_ban',
  'permanent_ban',
  'suspension',
  'messaging_restriction',
  'calling_restriction',
  'story_restriction',
  'group_restriction',
  'feature_restriction',
];

const DURATION_PRESETS = [
  { key: '1h', label: '1 hour', minutes: 60 },
  { key: '6h', label: '6 hours', minutes: 360 },
  { key: '12h', label: '12 hours', minutes: 720 },
  { key: '24h', label: '24 hours', minutes: 1440 },
  { key: '3d', label: '3 days', minutes: 4320 },
  { key: '7d', label: '7 days', minutes: 10080 },
  { key: '15d', label: '15 days', minutes: 21600 },
  { key: '30d', label: '30 days', minutes: 43200 },
  { key: '90d', label: '90 days', minutes: 129600 },
  { key: 'custom', label: 'Custom', minutes: null },
  { key: 'permanent', label: 'Permanent', minutes: null },
];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function isValidUuid(value) {
  return typeof value === 'string' && UUID_RE.test(value.trim().toLowerCase());
}

function effectivePermissions(role, overrides, allowedSet) {
  const known = new Set(ALL_PERMISSIONS);
  let list;
  if (Array.isArray(overrides)) {
    list = Array.from(new Set(overrides.filter((p) => typeof p === 'string' && known.has(p))));
  } else {
    list = ROLE_PERMISSIONS[role] ? ROLE_PERMISSIONS[role].slice() : [];
  }
  if (allowedSet) {
    const allowed = allowedSet instanceof Set ? allowedSet : new Set(allowedSet);
    list = list.filter((p) => allowed.has(p));
  }
  return list;
}

function hasPermission(perms, key) {
  if (!key) return true;
  if (!Array.isArray(perms)) return false;
  return perms.includes(key);
}

function toMs(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value < 1e11 ? Math.round(value * 1000) : Math.round(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d+(\.\d+)?$/.test(trimmed)) return toMs(Number(trimmed));
    const parsed = Date.parse(trimmed);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function createAdminAuthorizer(options = {}) {
  const supabaseApi = options.supabaseApi || require('./supabase');
  const authApi = options.authApi || require('./auth');
  const env = options.env || process.env;
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const secret = options.secret !== undefined ? options.secret : (env.SUPABASE_JWT_SECRET || '');
  const settingsProvider = typeof options.settingsProvider === 'function'
    ? options.settingsProvider
    : async () => null;
  const accessTtlMs = Number.isFinite(options.accessTtlMs) ? options.accessTtlMs : 15_000;
  const rateLimitPerMin = Number.isFinite(options.rateLimitPerMin) && options.rateLimitPerMin > 0
    ? options.rateLimitPerMin
    : 120;
  const nowFn = typeof options.nowMs === 'function' ? options.nowMs : () => Date.now();

  const accessCache = new Map();
  const buckets = new Map();
  const failures = new Map();

  function ipHashOf(req) {
    const fwd = req && req.headers ? String(req.headers['x-forwarded-for'] || '') : '';
    const ip = (fwd.split(',')[0] || '').trim()
      || (req && req.socket && req.socket.remoteAddress)
      || 'unknown';
    return crypto.createHash('sha256').update(`${ip}|${secret || 'nl-admin'}`).digest('hex').slice(0, 32);
  }

  async function getPolicy() {
    let settings = null;
    try {
      settings = await settingsProvider();
    } catch (_) {
      settings = null;
    }
    const sp = settings && settings.session_policy && typeof settings.session_policy === 'object'
      ? settings.session_policy
      : {};
    const sec = settings && settings.security_policy && typeof settings.security_policy === 'object'
      ? settings.security_policy
      : {};
    const maxAttempts = Number.isFinite(Number(sp.maxLoginAttempts))
      ? Math.min(Math.max(Math.floor(Number(sp.maxLoginAttempts)), 3), 100)
      : 15;
    const lockoutMinutes = Number.isFinite(Number(sp.lockoutMinutes))
      ? Math.min(Math.max(Number(sp.lockoutMinutes), 1), 1440)
      : 15;
    const maxAgeHours = Number.isFinite(Number(sp.adminSessionMaxAgeHours))
      ? Math.min(Math.max(Number(sp.adminSessionMaxAgeHours), 1), 720)
      : 24;
    return {
      maxAttempts,
      lockoutMinutes,
      maxAgeHours,
      require2faForOwners: sec.require2faForOwners === true,
    };
  }

  function failureKey(userId, req) {
    return `${String(userId).toLowerCase()}|${ipHashOf(req)}`;
  }

  function checkLockout(userId, req) {
    const hit = failures.get(failureKey(userId, req));
    if (!hit) return null;
    const now = nowFn();
    if (hit.lockedUntil && hit.lockedUntil > now) {
      return { locked: true, retryAfterSec: Math.max(1, Math.ceil((hit.lockedUntil - now) / 1000)) };
    }
    return null;
  }

  function recordFailure(userId, req, policy) {
    const key = failureKey(userId, req);
    const now = nowFn();
    const lockMs = policy.lockoutMinutes * 60_000;
    let entry = failures.get(key);
    if (!entry || now - entry.windowStart > lockMs) {
      entry = { count: 0, windowStart: now, lockedUntil: 0 };
    }
    if (entry.lockedUntil > now) {
      failures.set(key, entry);
      return { locked: true, retryAfterSec: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)) };
    }
    entry.count += 1;
    if (entry.count >= policy.maxAttempts) {
      entry.lockedUntil = now + lockMs;
    }
    failures.set(key, entry);
    if (failures.size > 20_000) {
      for (const [k, v] of failures) {
        if ((v.lockedUntil || 0) < now && now - v.windowStart > lockMs) failures.delete(k);
        if (failures.size <= 10_000) break;
      }
    }
    return {
      locked: entry.lockedUntil > now,
      retryAfterSec: entry.lockedUntil > now ? Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)) : 0,
    };
  }

  function clearFailures(userId, req) {
    if (!userId) return;
    failures.delete(failureKey(userId, req));
  }

  function consumeRateToken(userId) {
    const now = nowFn();
    let b = buckets.get(userId);
    if (!b) {
      b = { tokens: rateLimitPerMin, updatedAt: now };
    } else {
      const refill = ((now - b.updatedAt) / 60_000) * rateLimitPerMin;
      b.tokens = Math.min(rateLimitPerMin, b.tokens + Math.max(0, refill));
      b.updatedAt = now;
    }
    if (b.tokens < 1) {
      buckets.set(userId, b);
      const retryAfterSec = Math.max(1, Math.ceil((1 - b.tokens) / (rateLimitPerMin / 60)));
      return { ok: false, retryAfterSec };
    }
    b.tokens -= 1;
    buckets.set(userId, b);
    if (buckets.size > 20_000) {
      for (const [k, v] of buckets) {
        if (v.tokens >= rateLimitPerMin - 0.5) buckets.delete(k);
        if (buckets.size <= 10_000) break;
      }
    }
    return { ok: true };
  }

  function recordLoginEvent(userId, event, success, reason, req, deviceInfo) {
    if (!isValidUuid(userId) || !supabaseApi || typeof supabaseApi.rpcAsService !== 'function') return;
    const ua = req && req.headers && req.headers['user-agent'] ? String(req.headers['user-agent']) : '';
    Promise.resolve(supabaseApi.rpcAsService('admin_record_login_event', {
      p_user_id: String(userId).toLowerCase(),
      p_event: String(event || 'event').slice(0, 60),
      p_success: Boolean(success),
      p_reason: reason ? String(reason).slice(0, 200) : null,
      p_ip_hash: ipHashOf(req),
      p_device_info: String(deviceInfo || ua || '').slice(0, 200) || null,
    })).catch(() => {});
  }

  async function fetchAccess(userId) {
    const key = String(userId || '').trim().toLowerCase();
    const envIds = parseAdminEnvIds(env);
    const envOwner = envIds.has(key);
    let r = null;
    try {
      r = await supabaseApi.rpcAsService('admin_get_access', { p_user_id: key });
    } catch (err) {
      logger('admin authorizer rpc exception', err && err.message);
      r = { ok: false, status: 0, data: null, error: (err && err.message) || 'rpc_exception' };
    }

    if (r && r.ok && r.data && typeof r.data === 'object') {
      const d = r.data;
      const dbRole = typeof d.role === 'string' && ROLES.includes(d.role) ? d.role : null;
      const role = dbRole || (d.in_pro_admins || d.in_verification_admins ? 'ADMIN' : null);
      let permissions = Array.isArray(d.permissions)
        ? d.permissions.filter((p) => typeof p === 'string' && ALL_PERMISSIONS.includes(p))
        : (role ? ROLE_PERMISSIONS[role].slice() : []);
      let finalRole = role || null;
      if (envOwner) {
        finalRole = 'OWNER';
        permissions = ALL_PERMISSIONS.slice();
      }
      return {
        userId: key,
        isAdmin: Boolean(finalRole),
        role: finalRole,
        permissions,
        twoFaEnabled: Boolean(d.two_fa_enabled),
        adminSessionsRevokedAtMs: toMs(d.admin_sessions_revoked_at),
        sessionsRevokedAtMs: toMs(d.sessions_revoked_at !== undefined
          ? d.sessions_revoked_at
          : (d.profile && d.profile.sessions_revoked_at)),
        profile: d.profile && typeof d.profile === 'object' ? d.profile : null,
        inProAdmins: Boolean(d.in_pro_admins),
        inVerificationAdmins: Boolean(d.in_verification_admins),
        envOwner,
        legacyFallback: false,
        sqlMissing: false,
      };
    }

    const missing = isMissingSqlRpc(r);
    if (missing) {
      let legacyAdmin = false;
      try {
        const lr = await supabaseApi.rpcAsService('is_pro_admin_for', { p_user: key });
        legacyAdmin = Boolean(lr && lr.ok && lr.data === true);
      } catch (_) {
        legacyAdmin = false;
      }
      if (legacyAdmin || envOwner) {
        const role = envOwner ? 'OWNER' : 'ADMIN';
        return {
          userId: key,
          isAdmin: true,
          role,
          permissions: ROLE_PERMISSIONS[role].slice(),
          twoFaEnabled: false,
          adminSessionsRevokedAtMs: null,
          sessionsRevokedAtMs: null,
          profile: null,
          inProAdmins: legacyAdmin,
          inVerificationAdmins: false,
          envOwner,
          legacyFallback: true,
          sqlMissing: true,
        };
      }
    }

    return {
      userId: key,
      isAdmin: envOwner,
      role: envOwner ? 'OWNER' : null,
      permissions: envOwner ? ALL_PERMISSIONS.slice() : [],
      twoFaEnabled: false,
      adminSessionsRevokedAtMs: null,
      sessionsRevokedAtMs: null,
      profile: null,
      inProAdmins: false,
      inVerificationAdmins: false,
      envOwner,
      legacyFallback: false,
      sqlMissing: missing,
    };
  }

  async function resolveAdmin(userId, opts = {}) {
    const key = String(userId || '').trim().toLowerCase();
    if (!key) return null;
    const now = nowFn();
    const hit = accessCache.get(key);
    if (!opts.force && hit && hit.expiresAt > now) return hit.value;
    const value = await fetchAccess(key);
    accessCache.set(key, { value, expiresAt: nowFn() + accessTtlMs });
    if (accessCache.size > 10_000) {
      const firstKey = accessCache.keys().next().value;
      accessCache.delete(firstKey);
    }
    return value;
  }

  function invalidate(userId) {
    if (userId) accessCache.delete(String(userId).trim().toLowerCase());
    else accessCache.clear();
  }

  function extractBearerPayload(req, res, deps) {
    if (authApi && typeof authApi.bearer === 'function') {
      const p = authApi.bearer(req);
      if (p && typeof p === 'object') {
        if (p.payload && (p.userId || p.sub)) {
          return { payload: p.payload, userId: String(p.userId || p.payload.sub) };
        }
        if (p.sub) return { payload: p, userId: String(p.sub) };
      }
    }
    if (deps && typeof deps.requireAuthUser === 'function') {
      const info = deps.requireAuthUser(req, res);
      if (!info || !info.userId) return null;
      return {
        payload: info.payload || (info.rawJwt && authApi && typeof authApi.verifyToken === 'function'
          ? authApi.verifyToken(info.rawJwt)
          : null),
        userId: String(info.userId),
      };
    }
    return null;
  }

  async function requireAdmin(req, res, deps, permission = null, opts = {}) {
    const sendJson = deps.sendJson;
    const now = nowFn();

    const bearerInfo = extractBearerPayload(req, res, deps);
    if (!bearerInfo || !bearerInfo.userId) {
      sendJson(res, 401, { ok: false, error: 'unauthorized' });
      return null;
    }
    const userId = String(bearerInfo.userId).trim().toLowerCase();
    const payload = bearerInfo.payload || {};
    const iatSec = Number.isFinite(Number(payload.iat)) ? Number(payload.iat) : null;
    const iatMs = iatSec !== null ? iatSec * 1000 : null;

    const rate = consumeRateToken(userId);
    if (!rate.ok) {
      sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSec: rate.retryAfterSec });
      return null;
    }

    const lock = checkLockout(userId, req);
    if (lock && lock.locked) {
      sendJson(res, 429, { ok: false, error: 'admin_locked_out', retryAfterSec: lock.retryAfterSec });
      return null;
    }

    let admin;
    try {
      admin = await resolveAdmin(userId, { force: Boolean(opts.forceResolve) });
    } catch (err) {
      logger('resolveAdmin failed', err && err.message);
      sendJson(res, 503, { ok: false, error: 'admin_access_check_failed' });
      return null;
    }

    if (!admin || !admin.isAdmin) {
      sendJson(res, 403, { ok: false, error: 'pro_admin_forbidden', supabaseId: userId });
      return null;
    }

    if (!opts.skipSessionChecks) {
      if (admin.adminSessionsRevokedAtMs !== null && admin.adminSessionsRevokedAtMs > (iatMs || 0) + 1000) {
        sendJson(res, 401, { ok: false, error: 'admin_session_revoked' });
        return null;
      }
      if (admin.sessionsRevokedAtMs !== null && admin.sessionsRevokedAtMs > (iatMs || 0) + 1000) {
        sendJson(res, 401, { ok: false, error: 'session_revoked' });
        return null;
      }
    }

    const policy = await getPolicy();

    if (!opts.skipSessionChecks && iatMs !== null && (now - iatMs) > policy.maxAgeHours * 3_600_000) {
      sendJson(res, 401, { ok: false, error: 'session_expired' });
      return null;
    }

    let hasValid2faTicket = false;
    if (!opts.skip2fa) {
      const ticket = req && req.headers ? (req.headers['x-admin-2fa'] || '') : '';
      hasValid2faTicket = Boolean(ticket && secret && verifyTicket(ticket, userId, secret, now));
      if (admin.twoFaEnabled && !hasValid2faTicket) {
        sendJson(res, 403, { ok: false, error: 'admin_2fa_required' });
        return null;
      }
      if (!admin.twoFaEnabled && (policy.require2faForOwners && (admin.role === 'OWNER' || admin.envOwner))) {
        sendJson(res, 403, { ok: false, error: 'admin_2fa_enrollment_required' });
        return null;
      }
    }

    let required = permission;
    if (typeof permission === 'function') {
      required = permission(opts.body || {}, opts.query || {});
    }
    let permOk = true;
    let permLabel = null;
    if (typeof required === 'string' && required) {
      permOk = hasPermission(admin.permissions, required);
      permLabel = required;
    } else if (Array.isArray(required) && required.length > 0) {
      permOk = required.some((p) => hasPermission(admin.permissions, p));
      permLabel = required[0];
    }
    if (Array.isArray(opts.anyPermissions) && opts.anyPermissions.length > 0) {
      permOk = opts.anyPermissions.some((p) => hasPermission(admin.permissions, p));
      permLabel = opts.anyPermissions[0];
    }

    if (!permOk) {
      const fail = recordFailure(userId, req, policy);
      recordLoginEvent(userId, 'permission_denied', false, permLabel, req, opts.deviceInfo);
      if (fail.locked) {
        sendJson(res, 429, { ok: false, error: 'admin_locked_out', retryAfterSec: fail.retryAfterSec });
        return null;
      }
      sendJson(res, 403, {
        ok: false,
        error: `permission_denied:${permLabel}`,
        message: `Missing permission: ${permLabel}`,
      });
      return null;
    }

    const ctx = {
      ...admin,
      permissions: admin.permissions.slice(),
      userId,
      supabaseId: userId,
      payload,
      iat: iatSec,
      hasValid2faTicket,
      ipHash: ipHashOf(req),
    };
    if (req && typeof req === 'object') req.adminContext = ctx;
    return ctx;
  }

  return {
    requireAdmin,
    resolveAdmin,
    invalidate,
    recordFailure,
    clearFailures,
    checkLockout,
    recordLoginEvent,
    getPolicy,
    ipHashOf,
    effectivePermissions,
    hasPermission,
    constants: {
      ROLES,
      ALL_PERMISSIONS: ALL_PERMISSIONS.slice(),
      ROLE_PERMISSIONS,
      BAN_REASON_PRESETS: BAN_REASON_PRESETS.slice(),
      BAN_TYPES: BAN_TYPES.slice(),
      DURATION_PRESETS,
    },
  };
}

module.exports = {
  ROLES,
  ALL_PERMISSIONS,
  ROLE_PERMISSIONS,
  BAN_REASON_PRESETS,
  BAN_TYPES,
  DURATION_PRESETS,
  isValidUuid,
  effectivePermissions,
  hasPermission,
  createAdminAuthorizer,
};
