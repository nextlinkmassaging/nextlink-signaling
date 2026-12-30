'use strict';

/**
 * NextLink Admin platform HTTP service mounted at /pro/admin and /pro/admin/*.
 *
 * Security contract:
 * - Every route authenticates through adminRbac.authorizer.requireAdmin (bridge JWT,
 *   RBAC permission, session revocation, session age, lockout/rate limit, TOTP ticket).
 * - p_actor / p_actor_role always come from the verified admin context, never body.
 * - service_role key, JWT secret, FCM credentials and merchant secrets never leave
 *   this process; RPC output is recursively stripped of firebase_uid and 2FA secrets.
 *
 * Dependencies at require time are pure local modules only. ./supabase is loaded
 * lazily when no supabaseApi is injected; ./auth and firebase-admin are never
 * required at top level so offline tests and partial deploys stay safe.
 */

const crypto = require('crypto');
const { createAdminAuthorizer, isValidUuid, hasPermission, ROLES, ALL_PERMISSIONS, ROLE_PERMISSIONS, BAN_REASON_PRESETS, BAN_TYPES, DURATION_PRESETS } = require('./adminRbac');
const { generateSecret, verifyTotp, signTicket, otpauthUrl } = require('./adminTotp');
const { normalizeDecision, parsePriceBdt, parseOrderStatusFilter, parseAdminEnvIds } = require('./proRoutes');
const { isMissingSqlRpc } = require('./banGuard');

const TICKET_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_IMAGE_BYTES = 2 * 1024 * 1024;
const STORAGE_BUCKET = 'admin-media';
const PRODUCT_CATEGORIES = ['membership', 'badge', 'features', 'collections'];
const BADGE_TYPES = ['gold', 'blue', 'grey'];
const SETTINGS_KEYS = [
  'maintenance_mode',
  'registration_enabled',
  'store_enabled',
  'features',
  'push_enabled',
  'announcements_enabled',
  'platform_name',
  'support_email',
  'support_url',
  'announcement_text',
  'session_policy',
  'security_policy',
  'notification_prefs',
];
const CAMPAIGN_FIELDS = ['title', 'body', 'image_url', 'deep_link', 'audience', 'scheduled_at'];
const PRODUCT_FIELDS = [
  'id', 'category', 'product_type', 'title', 'subtitle', 'description',
  'price_bdt', 'duration_days', 'badge_type', 'sort_order', 'is_active', 'image_url',
];
const CONFLICT_TOKENS = [
  'order_not_pending',
  'product_has_orders_archive_instead',
  'campaign_not_editable',
  'campaign_not_cancellable',
  'appeal_already_reviewed',
  'appeal_already_pending',
  'duplicate_open_report',
  'report_already_closed',
  'username_taken',
  'phone_taken',
  'two_fa_already_enabled',
  'last_owner_protected',
];

const DEFAULT_SETTINGS = {
  maintenance_mode: false,
  registration_enabled: true,
  store_enabled: true,
  features: { messaging: true, calling: true, stories: true, groups: true, orders: true },
  push_enabled: true,
  announcements_enabled: true,
  platform_name: 'NextLink',
  support_email: null,
  support_url: null,
  announcement_text: null,
  session_policy: { adminSessionMaxAgeHours: 24, maxLoginAttempts: 15, lockoutMinutes: 15 },
  security_policy: { require2faForOwners: false },
  notification_prefs: {},
};

function parseBadgeStatusFilter(value) {
  const raw = String(value == null ? '' : value).trim().toLowerCase();
  if (!raw || raw === 'all') return null;
  if (['not_requested', 'pending', 'approved', 'rejected'].includes(raw)) return raw;
  return undefined;
}

function stripContext(msg) {
  const s = String(msg || '');
  const idx = s.indexOf('CONTEXT:');
  return (idx >= 0 ? s.slice(0, idx) : s).trim();
}

function mapRpcError(r) {
  if (!r || typeof r !== 'object') {
    return { status: 502, body: { ok: false, error: 'upstream_unreachable' } };
  }
  const data = r.data && typeof r.data === 'object' ? r.data : {};
  const code = typeof data.code === 'string' ? data.code : '';
  const rawMessage = [
    typeof data.message === 'string' ? data.message : '',
    typeof data.details === 'string' ? data.details : '',
    typeof r.error === 'string' ? r.error : '',
  ].filter(Boolean).join(' ');
  const firstLine = stripContext(typeof data.message === 'string' ? data.message : (typeof r.error === 'string' ? r.error : ''))
    .split('\n')[0]
    .trim();
  const combined = `${firstLine} ${typeof data.message === 'string' ? stripContext(data.message) : ''} ${typeof data.details === 'string' ? data.details : ''} ${typeof r.error === 'string' ? r.error : ''}`;

  // 1. Missing SQL / unapplied migration -> actionable 503.
  const missingCode = ['PGRST202', 'PGRST203', 'PGRST205', '42P01', '42703'].includes(code);
  if (isMissingSqlRpc(r) || missingCode || /schema cache|could not find the (function|table)|could not find .* in the schema cache/i.test(rawMessage)) {
    return {
      status: 503,
      body: {
        ok: false,
        error: 'admin_sql_missing',
        message: 'Admin SQL functions are not installed or schema cache is stale.',
      },
    };
  }

  // 2. Service auth missing vs upstream network unreachable.
  if (r.error === 'no_service_token' || /\bno_service_token\b/.test(combined)) {
    return { status: 503, body: { ok: false, error: 'service_auth_not_configured' } };
  }
  if (r.status === 0) {
    return { status: 502, body: { ok: false, error: 'upstream_unreachable' } };
  }

  // 3. Authorization / privilege escalation guards.
  if (
    code === '42501' ||
    /permission_denied|permission_exceeds_caller|only_owner_can|actor_required/i.test(combined)
  ) {
    const m = combined.match(
      /(permission_denied:[a-z0-9_.]+|permission_exceeds_caller(?::[a-z0-9_.]+)?|only_owner_can_[a-z_]+|actor_required|permission_denied)/
    );
    const token = m ? m[1] : 'permission_denied';
    return { status: 403, body: { ok: false, error: token } };
  }

  // 4. Conflicts (409) MUST be checked before 22023 (Postgres maps both to HTTP 400).
  if (code === '23505') {
    for (const token of CONFLICT_TOKENS) {
      if (combined.includes(token)) return { status: 409, body: { ok: false, error: token } };
    }
    if (/username/i.test(combined)) return { status: 409, body: { ok: false, error: 'username_taken' } };
    if (/phone/i.test(combined)) return { status: 409, body: { ok: false, error: 'phone_taken' } };
    return { status: 409, body: { ok: false, error: 'already_exists' } };
  }
  if (code === '23503') {
    const token = /product/i.test(combined) ? 'product_has_orders_archive_instead' : 'resource_in_use';
    return { status: 409, body: { ok: false, error: token } };
  }
  if (/Order is already .* cannot transition|cannot transition .*Order is already|Order is already /i.test(firstLine)) {
    return { status: 409, body: { ok: false, error: 'order_not_pending' } };
  }
  for (const token of CONFLICT_TOKENS) {
    if (new RegExp(`\\b${token}\\b`).test(firstLine) || new RegExp(`\\b${token}\\b`).test(combined)) {
      return { status: 409, body: { ok: false, error: token } };
    }
  }

  // 5. Not found (404).
  const nfToken = firstLine.match(/\b([a-z][a-z0-9]*(?:_[a-z0-9]+)*_not_found)\b/);
  if (nfToken) return { status: 404, body: { ok: false, error: nfToken[1] } };
  const legacyNf = firstLine.match(/^(User|Order|Product|Entitlement|Report|Group|Campaign|Appeal) not found$/i);
  if (legacyNf) {
    return { status: 404, body: { ok: false, error: `${legacyNf[1].toLowerCase()}_not_found` } };
  }
  if (r.status === 404) return { status: 404, body: { ok: false, error: 'not_found' } };

  // 6. Validation errors (22023 / HTTP 400 / 422).
  if (code === '22023' || code === '22P02' || r.status === 400 || r.status === 422) {
    const legacyMap = [
      [/^Decision must be approve or reject$/i, 'invalid_decision'],
      [/^Badge type must be gold, blue, or grey$/i, 'invalid_badge_type'],
      [/^Invalid user filter$/i, 'invalid_filter'],
      [/^Invalid order status filter$/i, 'invalid_status'],
      [/^Invalid badge status filter$/i, 'invalid_badge_status'],
      [/^Price must be between/i, 'invalid_price'],
      [/^Invalid campaign status$/i, 'invalid_campaign_status'],
    ];
    for (const [re, token] of legacyMap) {
      if (re.test(firstLine)) return { status: 400, body: { ok: false, error: token } };
    }
    if (/^[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?::[a-z0-9_.]+)?$/.test(firstLine) && firstLine.length <= 100) {
      return { status: 400, body: { ok: false, error: firstLine } };
    }
    if (code === '22P02') return { status: 400, body: { ok: false, error: 'invalid_input' } };
    return { status: 400, body: { ok: false, error: 'invalid_request' } };
  }

  const status = r.status >= 400 && r.status < 600 ? r.status : 502;
  return { status, body: { ok: false, error: 'upstream_rpc_error' } };
}

function cleanRpcData(value) {
  if (Array.isArray(value)) return value.map(cleanRpcData);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === 'firebase_uid' || k === 'secret_base32' || k === 'pending_secret_base32') continue;
      out[k] = cleanRpcData(v);
    }
    return out;
  }
  return value;
}

function cleanText(value, maxLen = 500) {
  if (value === undefined || value === null) return '';
  return String(value).trim().slice(0, maxLen);
}

function strOrNull(value, maxLen = 500) {
  const s = cleanText(value, maxLen);
  return s ? s : null;
}

function pick(body, query, names) {
  for (const name of names) {
    if (body && body[name] !== undefined) return body[name];
    if (query && query[name] !== undefined) return query[name];
  }
  return undefined;
}

function parseLimit(value, def = 50, max = 200) {
  const n = Number(value);
  if (!Number.isFinite(n)) return def;
  return Math.min(Math.max(Math.floor(n), 1), max);
}

function parseOffset(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 0;
  return Math.min(Math.max(Math.floor(n), 0), 1000000);
}

function parseNullableInt(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  if (!Number.isInteger(n)) return NaN;
  return n;
}

function normalizeFeatureList(input) {
  const out = [];
  const add = (raw) => {
    const f = String(raw || '').trim().toLowerCase();
    const norm = f === 'story' ? 'stories'
      : f === 'group' ? 'groups'
      : (f === 'order' || f === 'store' || f === 'membership') ? 'orders'
      : f;
    if (['messaging', 'calling', 'stories', 'groups', 'orders'].includes(norm) && !out.includes(norm)) {
      out.push(norm);
    }
  };
  if (Array.isArray(input)) input.forEach(add);
  else if (input && typeof input === 'object') {
    for (const [k, v] of Object.entries(input)) if (v === true || v === 'true') add(k);
  }
  return out;
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function mapAdminPermissionForRoute(sub) {
  const table = {
    '/dashboard': 'dashboard.view',
    '/dashboard/stats': 'dashboard.view',
    '/analytics': 'analytics.view',
    '/analytics/overview': 'analytics.view',
    '/users/list': 'users.view',
    '/users/details': 'users.view',
    '/users/update': 'users.edit',
    '/users/ban-history': 'users.view',
    '/users/sessions/revoke': 'users.suspend',
    '/users/unban': 'users.unban',
    '/ban/sweep-expired': 'users.ban.temp',
    '/ban/reason-presets': 'users.view',
    '/appeals/list': 'appeals.view',
    '/appeals/review': 'appeals.review',
    '/verification/stats': 'badges.view',
    '/verification/list': 'badges.view',
    '/verification/review': 'badges.manage',
    '/verification/assign': 'badges.manage',
    '/verification/revoke': 'badges.manage',
    '/verification/history': 'badges.view',
    '/badges/assign': 'badges.manage',
    '/badges/revoke': 'badges.manage',
    '/store/products': 'store.view',
    '/store/product-upsert': 'store.manage',
    '/store/product-active': 'store.manage',
    '/store/product-delete': 'store.manage',
    '/store/product-archive': 'store.manage',
    '/memberships/overview': 'memberships.view',
    '/memberships/list': 'memberships.view',
    '/memberships/revoke': 'memberships.manage',
    '/payments/list': 'payments.view',
    '/payments/details': 'payments.view',
    '/payments/review': 'payments.review',
    '/payments/request-info': 'payments.review',
    '/payments/revenue': 'payments.view',
    '/reports/list': 'reports.view',
    '/reports/review': 'reports.manage',
    '/reports/history': 'reports.view',
    '/groups/list': 'groups.view',
    '/groups/details': 'groups.view',
    '/groups/moderation': 'groups.manage',
    '/groups/history': 'groups.view',
    '/notifications/list': 'notifications.view',
    '/notifications/stats': 'notifications.view',
    '/notifications/create': 'notifications.send',
    '/notifications/update': 'notifications.send',
    '/notifications/cancel': 'notifications.send',
    '/notifications/run': 'notifications.send',
    '/settings/get': 'settings.view',
    '/settings/set': 'settings.manage',
    '/admins/list': 'admins.view',
    '/admins/details': 'admins.view',
    '/admins/set-role': 'admins.manage',
    '/audit/list': 'audit.view',
    '/audit/actions': 'audit.view',
  };
  return Object.prototype.hasOwnProperty.call(table, sub) ? table[sub] : undefined;
}

function createAdminPlatformService(options = {}) {
  const supabaseApi = options.supabaseApi || require('./supabase');
  const firebaseApi = options.firebaseApi || null;
  const banGuard = options.banGuard || null;
  const env = options.env || process.env;
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const isOnline = typeof options.isOnline === 'function' ? options.isOnline : () => false;
  const getOnlineCount = typeof options.getOnlineCount === 'function' ? options.getOnlineCount : () => 0;
  const disconnectUser = typeof options.disconnectUser === 'function' ? options.disconnectUser : () => {};
  const nowFn = typeof options.nowMs === 'function' ? options.nowMs : () => Date.now();
  const fetchImpl = typeof options.fetchImpl === 'function'
    ? options.fetchImpl
    : (...args) => globalThis.fetch(...args);

  let settingsCache = JSON.parse(JSON.stringify(DEFAULT_SETTINGS));
  let settingsLoadedAt = 0;

  async function refreshSettings(force = false) {
    const now = nowFn();
    if (!force && settingsLoadedAt && now - settingsLoadedAt < 30_000) return settingsCache;
    if (!supabaseApi || typeof supabaseApi.rpcAsService !== 'function') return settingsCache;
    try {
      const r = await supabaseApi.rpcAsService('admin_get_settings', {});
      if (r && r.ok && isPlainObject(r.data)) {
        const clean = cleanRpcData(r.data);
        const inner = isPlainObject(clean.settings) ? clean.settings : clean;
        settingsCache = { ...settingsCache, ...inner };
        settingsLoadedAt = now;
      }
    } catch (err) {
      logger('admin settings refresh failed', err && err.message);
    }
    return settingsCache;
  }

  const authorizer = options.authorizer || createAdminAuthorizer({
    supabaseApi,
    authApi: options.authApi || null,
    env,
    logger,
    secret: options.secret !== undefined ? options.secret : (env.SUPABASE_JWT_SECRET || ''),
    settingsProvider: async () => refreshSettings(false),
    accessTtlMs: options.accessTtlMs,
    rateLimitPerMin: options.rateLimitPerMin,
    nowMs: options.nowMs,
  });

  function ticketSecret() {
    if (options.secret !== undefined && options.secret !== null) return options.secret;
    return env.SUPABASE_JWT_SECRET || '';
  }

  function isFeatureEnabled(feature) {
    const f = String(feature || '').trim().toLowerCase();
    const features = settingsCache.features && typeof settingsCache.features === 'object'
      ? settingsCache.features
      : {};
    if (features[f] === false) return false;
    if ((f === 'orders' || f === 'store') && settingsCache.store_enabled === false) return false;
    return true;
  }

  function isMaintenanceMode() {
    return settingsCache.maintenance_mode === true;
  }

  const presenceSentAt = new Map();
  function recordBridgeUser(userId, firebaseUid) {
    if (!isValidUuid(userId)) return;
    const key = userId.trim().toLowerCase();
    const now = Date.now();
    const last = presenceSentAt.get(key) || 0;
    if (now - last < 5 * 60_000) return;
    presenceSentAt.set(key, now);
    if (presenceSentAt.size > 20_000) {
      for (const [k, ts] of presenceSentAt) {
        if (now - ts > 10 * 60_000) presenceSentAt.delete(k);
      }
    }
    Promise.resolve(
      supabaseApi.rpcAsService('admin_record_user_presence', {
        p_user_id: key,
        p_firebase_uid: firebaseUid ? String(firebaseUid).slice(0, 128) : null,
      })
    ).catch(() => {});
  }

  async function rpc(fn, params) {
    try {
      return await supabaseApi.rpcAsService(fn, params || {});
    } catch (err) {
      logger('admin rpc exception', fn, err && err.message);
      return { ok: false, status: 0, data: null, error: (err && err.message) || 'rpc_exception' };
    }
  }

  function sendEnvelope(res, sendJson, shaped, opts = {}) {
    if (opts.legacyData) {
      sendJson(res, 200, { ok: true, data: shaped === undefined ? null : shaped });
      return;
    }
    if (Array.isArray(shaped)) {
      sendJson(res, 200, { ok: true, items: shaped, data: shaped, ...(opts.extra || {}) });
      return;
    }
    if (isPlainObject(shaped)) {
      const extra = opts.extra || {};
      sendJson(res, 200, { ...shaped, ok: true, data: shaped, ...extra });
      return;
    }
    sendJson(res, 200, { ok: true, data: shaped === undefined ? null : shaped, ...(opts.extra || {}) });
  }

  async function runRpc(res, sendJson, fn, params, shapeFn, opts = {}) {
    const r = await rpc(fn, params);
    if (!r || !r.ok) {
      const mapped = mapRpcError(r);
      sendJson(res, mapped.status, mapped.body);
      return null;
    }
    const clean = cleanRpcData(r.data);
    const shaped = shapeFn ? shapeFn(clean, r.data) : clean;
    if (shaped === undefined && opts.omitWhenUndefined) {
      sendJson(res, 404, { ok: false, error: opts.notFoundCode || 'not_found' });
      return null;
    }
    sendEnvelope(res, sendJson, shaped, opts);
    return shaped;
  }

  function badTotpFactory(req, res, sendJson, ctx) {
    return async (code) => {
      const policy = await authorizer.getPolicy();
      const fail = authorizer.recordFailure(ctx.userId, req, policy);
      authorizer.recordLoginEvent(ctx.userId, '2fa_failed', false, code, req);
      if (fail && fail.locked) {
        sendJson(res, 429, { ok: false, error: 'admin_locked_out', retryAfterSec: fail.retryAfterSec });
        return;
      }
      sendJson(res, 400, { ok: false, error: code });
    };
  }

  function issueTicket(userId) {
    const secret = ticketSecret();
    if (!secret) return null;
    return signTicket(userId, secret, TICKET_TTL_MS);
  }

  async function revokeFirebaseForUser(userId, knownFirebaseUid) {
    let firebaseUid = knownFirebaseUid || null;
    if (!firebaseUid && supabaseApi && typeof supabaseApi.restGet === 'function' && isValidUuid(userId)) {
      try {
        const pr = await supabaseApi.restGet(
          `profiles?select=firebase_uid&id=eq.${encodeURIComponent(userId)}`,
          { useService: true }
        );
        if (pr && pr.ok && Array.isArray(pr.data) && pr.data[0]) {
          firebaseUid = pr.data[0].firebase_uid || null;
        }
      } catch (_) {}
    }
    if (!firebaseUid) return false;
    try {
      const adminSdk = require('firebase-admin');
      if (adminSdk && adminSdk.apps && adminSdk.apps.length && typeof adminSdk.auth === 'function') {
        await adminSdk.auth().revokeRefreshTokens(firebaseUid);
        return true;
      }
    } catch (err) {
      logger('revokeRefreshTokens skipped', err && err.message);
    }
    return false;
  }

  function applyModerationSideEffects(targetId, userObj, opts = {}) {
    const uid = (userObj && userObj.id) || targetId;
    if (banGuard && typeof banGuard.setLocalState === 'function' && userObj) {
      banGuard.setLocalState(uid, userObj);
    }
    if (!userObj) return;
    if (userObj.is_banned) {
      try { disconnectUser(uid, 4003, 'account_banned'); } catch (_) {}
      if (!opts.skipFirebaseRevoke) revokeFirebaseForUser(uid).catch(() => {});
    } else if (userObj.account_status === 'suspended') {
      try { disconnectUser(uid, 4003, 'account_suspended'); } catch (_) {}
    }
  }

  function normalizeModeration(body) {
    const uiType = cleanText(pick(body, null, ['banType', 'ban_type', 'type']), 40).toLowerCase();
    let action = cleanText(body.action, 30).toLowerCase();
    let btype = uiType === 'permanent' || uiType === 'permanent_ban' ? 'permanent' : 'temporary';
    let features = normalizeFeatureList(body.features);
    const durationRaw = pick(body, null, ['durationMinutes', 'duration_minutes']);
    let duration = parseNullableInt(durationRaw);
    const restoreAll = body.restoreAll === true || body.restore_all === true;

    if (uiType === 'temporary_ban' || uiType === 'temporary' || uiType === 'temp') {
      if (!action || action === 'ban') { action = 'ban'; btype = 'temporary'; }
    } else if (uiType === 'permanent_ban') {
      if (!action || action === 'ban') { action = 'ban'; btype = 'permanent'; }
    } else if (uiType === 'suspension' || uiType === 'suspend') {
      action = 'suspend';
    } else if (uiType === 'messaging_restriction') {
      action = 'restrict'; features = ['messaging'];
    } else if (uiType === 'calling_restriction') {
      action = 'restrict'; features = ['calling'];
    } else if (uiType === 'story_restriction' || uiType === 'stories_restriction') {
      action = 'restrict'; features = ['stories'];
    } else if (uiType === 'group_restriction' || uiType === 'groups_restriction') {
      action = 'restrict'; features = ['groups'];
    } else if (uiType === 'feature_restriction') {
      action = 'restrict';
    }

    if (action === 'suspension') action = 'suspend';
    if (action === 'unsuspend') action = 'restore';
    if (action === 'ban') {
      if (btype === 'permanent' || uiType === 'permanent') {
        btype = 'permanent';
        duration = null;
      } else {
        btype = 'temporary';
      }
    } else if (action === 'unban' && restoreAll) {
      action = 'restore_all';
    }

    return {
      action,
      btype,
      duration,
      durationRaw,
      features,
      reason: strOrNull(pick(body, null, ['reason']), 500),
      notes: strOrNull(pick(body, null, ['notes', 'note']), 1000),
      confirmPermanent: Boolean(pick(body, null, ['confirmPermanent', 'confirm_permanent'])),
    };
  }

  function moderatePermission(m) {
    if (m.action === 'ban') {
      const isPerm = m.btype === 'permanent' || (m.duration === null && m.btype !== 'temporary');
      return isPerm ? 'users.ban.perm' : 'users.ban.temp';
    }
    if (m.action === 'unban' || m.action === 'restore_all') return 'users.unban';
    if (m.action === 'suspend' || m.action === 'restore') return 'users.suspend';
    if (m.action === 'restrict' || m.action === 'unrestrict') return 'users.restrict';
    return 'users.view';
  }

  async function runModerateRpc(res, sendJson, ctx, targetId, m) {
    if (targetId === ctx.userId) {
      sendJson(res, 400, { ok: false, error: 'cannot_ban_self' });
      return;
    }
    if (m.action === 'ban' && m.btype === 'temporary') {
      if (!Number.isInteger(m.duration) || m.duration < 1 || m.duration > 5256000) {
        sendJson(res, 400, { ok: false, error: 'invalid_ban_duration' });
        return;
      }
    }
    if (m.action !== 'ban' && m.duration !== null && (!Number.isInteger(m.duration) || m.duration < 1 || m.duration > 5256000)) {
      sendJson(res, 400, { ok: false, error: 'invalid_ban_duration' });
      return;
    }
    if (m.action === 'restrict' && m.features.length === 0) {
      sendJson(res, 400, { ok: false, error: 'restriction_features_required' });
      return;
    }
    const params = {
      p_user_id: targetId,
      p_action: m.action,
      p_ban_type: m.btype,
      p_duration_minutes: m.action === 'ban' && m.btype === 'permanent' ? null : m.duration,
      p_features: m.features,
      p_reason: m.reason,
      p_notes: m.notes,
      p_actor: ctx.userId,
      p_confirm_permanent: m.confirmPermanent,
      p_actor_role: ctx.role,
    };
    await runRpc(res, sendJson, 'admin_moderate_user', params, (clean) => {
      if (isPlainObject(clean)) applyModerationSideEffects(targetId, clean);
      return clean;
    });
  }

  // ---------------- Campaign runner ----------------

  const inFlight = new Set();
  const cancelledIds = new Set();

  async function runCampaign(id) {
    if (!isValidUuid(id)) return { ok: false, error: 'invalid_campaign_id', status: 400 };
    const cid = id.trim().toLowerCase();
    if (inFlight.has(cid)) return { ok: false, skipped: true, reason: 'already_running' };
    inFlight.add(cid);
    try {
      const claimR = await rpc('admin_claim_campaign', { p_campaign_id: cid });
      if (!claimR || !claimR.ok) {
        const mapped = mapRpcError(claimR);
        return { ok: false, error: mapped.body.error, status: mapped.status };
      }
      if (!claimR.data || !isPlainObject(claimR.data)) {
        return { ok: true, claimed: false };
      }
      const c = cleanRpcData(claimR.data);

      let processed = 0;
      let sent = 0;
      let failed = 0;
      let noToken = 0;
      let tokenOk = 0;
      let tokenFail = 0;
      let totalUsers = 0;
      let lastError = null;
      let cancelled = false;
      let afterUser = null;

      for (let pageIdx = 0; pageIdx < 10000; pageIdx += 1) {
        if (cancelledIds.has(cid)) { cancelled = true; break; }
        const pageR = await rpc('admin_campaign_target_page', {
          p_campaign_id: cid,
          p_after_user: afterUser,
          p_limit: 500,
        });
        if (!pageR || !pageR.ok) {
          const mapped = mapRpcError(pageR);
          lastError = mapped.body.error || 'target_page_failed';
          break;
        }
        const entries = Array.isArray(pageR.data) ? pageR.data : [];
        if (entries.length === 0) break;
        totalUsers += entries.length;

        let cursor = 0;
        const workerCount = Math.min(8, entries.length);
        const workers = Array.from({ length: workerCount }, async () => {
          while (cursor < entries.length) {
            if (cancelledIds.has(cid)) return;
            const entry = entries[cursor++];
            const rawTokens = Array.isArray(entry.tokens) ? entry.tokens : [];
            const tokens = Array.from(new Set(rawTokens.filter((t) => typeof t === 'string' && t.length > 0)));
            processed += 1;
            if (tokens.length === 0) {
              noToken += 1;
              continue;
            }
            let anyOk = false;
            for (const token of tokens) {
              if (cancelledIds.has(cid)) break;
              let sr = null;
              try {
                sr = firebaseApi && typeof firebaseApi.sendRich === 'function'
                  ? await firebaseApi.sendRich(token, {
                      title: c.title,
                      body: c.body,
                      imageUrl: c.image_url || null,
                      deepLink: c.deep_link || null,
                      campaignId: cid,
                    })
                  : { ok: false, error: 'push_not_configured' };
              } catch (err) {
                sr = { ok: false, error: (err && err.message) || 'send_failed' };
              }
              if (sr && sr.ok) {
                tokenOk += 1;
                anyOk = true;
              } else {
                tokenFail += 1;
                if (sr && sr.error) lastError = String(sr.error).slice(0, 300);
              }
              if (sr && (sr.unregistered || sr.invalidToken) && typeof supabaseApi.deleteInvalidToken === 'function') {
                try { await supabaseApi.deleteInvalidToken(token); } catch (_) {}
              }
            }
            if (anyOk) sent += 1;
            else failed += 1;
          }
        });
        await Promise.all(workers);

        const prog = await rpc('admin_update_campaign_progress', {
          p_campaign_id: cid,
          p_processed: processed,
          p_sent: sent,
          p_failed: failed,
          p_no_token: noToken,
          p_token_ok: tokenOk,
          p_token_fail: tokenFail,
          p_total: totalUsers,
        });
        if (!prog || !prog.ok) {
          lastError = 'progress_update_failed';
          break;
        }
        // SQL returns null when campaign is no longer in 'sending' (cancelled elsewhere).
        if (prog.data === null) cancelled = true;
        if (cancelled || cancelledIds.has(cid)) { cancelled = true; break; }

        const lastEntry = entries[entries.length - 1];
        afterUser = lastEntry && lastEntry.user_id ? String(lastEntry.user_id).toLowerCase() : null;
        if (!afterUser) break;
      }

      const finalStatus = cancelled
        ? 'cancelled'
        : ((lastError === 'progress_update_failed' || (sent === 0 && tokenOk === 0 && (tokenFail > 0 || lastError)))
          ? 'failed'
          : 'sent');
      const fin = await rpc('admin_finish_campaign', {
        p_campaign_id: cid,
        p_status: finalStatus,
        p_last_error: lastError ? String(lastError).slice(0, 500) : null,
      });
      return {
        ok: true,
        claimed: true,
        status: finalStatus,
        cancelled,
        processed,
        sent,
        failed,
        noToken,
        tokenOk,
        tokenFail,
        campaign: fin && fin.ok ? cleanRpcData(fin.data) : null,
      };
    } finally {
      inFlight.delete(cid);
      cancelledIds.delete(cid);
    }
  }

  // ---------------- Timers ----------------

  let timers = [];
  let started = false;
  let campaignTickRunning = false;

  function start() {
    if (started) return;
    started = true;
    refreshSettings(true).catch(() => {});

    const campaignTimer = setInterval(() => {
      if (campaignTickRunning) return;
      campaignTickRunning = true;
      (async () => {
        try {
          const r = await rpc('admin_due_campaign_ids', { p_limit: 10 });
          if (r && r.ok && Array.isArray(r.data)) {
            for (const id of r.data) {
              if (typeof id === 'string' && isValidUuid(id)) {
                await runCampaign(id).catch((err) => logger('due campaign run error', err && err.message));
              }
            }
          }
        } catch (err) {
          logger('campaign timer error', err && err.message);
        } finally {
          campaignTickRunning = false;
        }
      })();
    }, 15_000);
    campaignTimer.unref();

    const expiryTimer = setInterval(() => {
      (async () => {
        await rpc('admin_expire_due_bans', {});
        if (banGuard && typeof banGuard.refreshAllBanned === 'function') {
          await banGuard.refreshAllBanned().catch(() => {});
        }
      })().catch(() => {});
    }, 60_000);
    expiryTimer.unref();

    const settingsTimer = setInterval(() => {
      refreshSettings(true).catch(() => {});
    }, 30_000);
    settingsTimer.unref();

    timers = [campaignTimer, expiryTimer, settingsTimer];
  }

  function stop() {
    for (const t of timers) clearInterval(t);
    timers = [];
    started = false;
  }

  // ---------------- HTTP router ----------------

  async function handleHttp(req, res, pathname, deps) {
    if (pathname !== '/pro/admin' && !pathname.startsWith('/pro/admin/')) return false;
    const { requireAuthUser, readJsonBody, sendJson } = deps;
    const depsForAuth = { requireAuthUser, sendJson };
    const method = String(req.method || 'GET').toUpperCase();
    const isGet = method === 'GET';
    const isPost = method === 'POST';
    const isWriteBody = isPost || method === 'PUT' || method === 'PATCH';

    const sub = pathname.slice('/pro/admin'.length) || '';
    const query = {};
    try {
      const u = new URL(req.url || '/', 'http://localhost');
      for (const [k, v] of u.searchParams.entries()) query[k] = v;
    } catch (_) {}

    let body = {};
    if (isWriteBody) {
      try {
        const maxBytes = sub === '/media/upload' ? 4 * 1024 * 1024 : 64 * 1024;
        body = await readJsonBody(req, maxBytes);
        if (!isPlainObject(body)) body = {};
      } catch (err) {
        const msg = (err && err.message) || '';
        sendJson(res, 400, { ok: false, error: msg.includes('body too large') ? 'body_too_large' : 'invalid_json' });
        return true;
      }
    }

    const authOpts = (extra = {}) => ({ body, query, ...extra });

    async function requirePerm(permission, opts = {}) {
      const ctx = await authorizer.requireAdmin(req, res, depsForAuth, permission, authOpts(opts));
      if (!ctx) return null;
      if (banGuard) {
        if (typeof banGuard.isKnownBanned === 'function' && banGuard.isKnownBanned(ctx.userId)) {
          sendJson(res, 403, { ok: false, error: 'account_banned' });
          return null;
        }
        if (typeof banGuard.isSuspended === 'function' && banGuard.isSuspended(ctx.userId)) {
          sendJson(res, 403, { ok: false, error: 'account_suspended' });
          return null;
        }
      }
      return ctx;
    }

    async function requireSelfOrPerm(target, selfPermOther, opts = {}) {
      const base = await requirePerm(null, opts);
      if (!base) return null;
      if (target && String(target).trim().toLowerCase() !== base.userId && !hasPermission(base.permissions, selfPermOther)) {
        sendJson(res, 403, { ok: false, error: `permission_denied:${selfPermOther}` });
        return null;
      }
      return base;
    }

    function badRequest(code) {
      sendJson(res, 400, { ok: false, error: code });
      return true;
    }

    function notFound() {
      sendJson(res, 404, { ok: false, error: 'not_found' });
      return true;
    }

    function methodNotAllowed() {
      sendJson(res, 405, { ok: false, error: 'method_not_allowed' });
      return true;
    }

    try {
      // ---------- Auth & 2FA ----------
      if (sub === '/auth/me') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm(null, { skip2fa: true });
        if (!admin) return true;
        await refreshSettings(false);
        const shaped = {
          user_id: admin.userId,
          supabaseId: admin.userId,
          role: admin.role,
          permissions: admin.permissions,
          two_fa_enabled: Boolean(admin.twoFaEnabled),
          requires2fa: Boolean(admin.twoFaEnabled && !admin.hasValid2faTicket),
          profile: admin.profile ? cleanRpcData(admin.profile) : null,
          env_owner: Boolean(admin.envOwner),
          server_time: new Date(nowFn()).toISOString(),
          settings_summary: {
            maintenance_mode: settingsCache.maintenance_mode === true,
            platform_name: settingsCache.platform_name || 'NextLink',
            push_enabled: settingsCache.push_enabled !== false,
            announcements_enabled: settingsCache.announcements_enabled !== false,
          },
        };
        sendEnvelope(res, sendJson, shaped);
        return true;
      }

      if (sub === '/auth/2fa/setup') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(null, { skip2fa: true });
        if (!admin) return true;
        if (admin.twoFaEnabled) {
          sendJson(res, 409, { ok: false, error: 'two_fa_already_enabled' });
          return true;
        }
        const secret = generateSecret();
        const r = await rpc('admin_2fa_set_pending', { p_user_id: admin.userId, p_secret_base32: secret });
        if (!r || !r.ok) {
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const account = (admin.profile && (admin.profile.username || admin.profile.full_name)) || admin.userId.slice(0, 8);
        const issuer = 'NextLink Admin';
        const url = otpauthUrl({ secret, issuer, account });
        sendJson(res, 200, {
          ok: true,
          secret,
          secret_base32: secret,
          otpauthUrl: url,
          issuer,
          data: { secret, otpauthUrl: url },
        });
        return true;
      }

      if (sub === '/auth/2fa/enable') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(null, { skip2fa: true });
        if (!admin) return true;
        const code = cleanText(pick(body, null, ['code', 'totp', 'token']), 16).replace(/\s+/g, '');
        const getR = await rpc('admin_2fa_get', { p_user_id: admin.userId });
        if (!getR || !getR.ok) {
          const mapped = mapRpcError(getR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const pending = getR.data && getR.data.pending_secret_base32;
        if (!pending) return badRequest('two_fa_setup_required');
        const okCode = verifyTotp(code, pending, { nowMs: nowFn() });
        if (!okCode) {
          await badTotpFactory(req, res, sendJson, admin)('invalid_2fa_code');
          return true;
        }
        const setR = await rpc('admin_2fa_set_enabled', {
          p_user_id: admin.userId,
          p_secret_base32: pending,
          p_enabled: true,
          p_actor: admin.userId,
        });
        if (!setR || !setR.ok) {
          const mapped = mapRpcError(setR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        authorizer.invalidate(admin.userId);
        authorizer.clearFailures(admin.userId, req);
        const ticket = issueTicket(admin.userId);
        if (!ticket) {
          sendJson(res, 503, { ok: false, error: 'service_auth_not_configured' });
          return true;
        }
        authorizer.recordLoginEvent(admin.userId, '2fa_enabled', true, null, req);
        sendJson(res, 200, { ok: true, enabled: true, ticket, expiresIn: 43200, data: { enabled: true, ticket } });
        return true;
      }

      if (sub === '/auth/2fa/disable') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(null, { skip2fa: true });
        if (!admin) return true;
        const code = cleanText(pick(body, null, ['code', 'totp', 'token']), 16).replace(/\s+/g, '');
        const getR = await rpc('admin_2fa_get', { p_user_id: admin.userId });
        if (!getR || !getR.ok) {
          const mapped = mapRpcError(getR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const secret = getR.data && getR.data.enabled && getR.data.secret_base32;
        if (!secret) return badRequest('two_fa_not_enabled');
        if (!verifyTotp(code, secret, { nowMs: nowFn() })) {
          await badTotpFactory(req, res, sendJson, admin)('invalid_2fa_code');
          return true;
        }
        const setR = await rpc('admin_2fa_set_enabled', {
          p_user_id: admin.userId,
          p_secret_base32: null,
          p_enabled: false,
          p_actor: admin.userId,
        });
        if (!setR || !setR.ok) {
          const mapped = mapRpcError(setR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        authorizer.invalidate(admin.userId);
        authorizer.clearFailures(admin.userId, req);
        authorizer.recordLoginEvent(admin.userId, '2fa_disabled', true, null, req);
        sendJson(res, 200, { ok: true, enabled: false, data: { enabled: false } });
        return true;
      }

      if (sub === '/auth/2fa/verify') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(null, { skip2fa: true });
        if (!admin) return true;
        const code = cleanText(pick(body, null, ['code', 'totp', 'token']), 16).replace(/\s+/g, '');
        const getR = await rpc('admin_2fa_get', { p_user_id: admin.userId });
        if (!getR || !getR.ok) {
          const mapped = mapRpcError(getR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const secret = getR.data && getR.data.enabled && getR.data.secret_base32;
        if (!secret || !getR.data.enabled) return badRequest('two_fa_not_enabled');
        if (!verifyTotp(code, secret, { nowMs: nowFn() })) {
          await badTotpFactory(req, res, sendJson, admin)('invalid_2fa_code');
          return true;
        }
        authorizer.clearFailures(admin.userId, req);
        authorizer.invalidate(admin.userId);
        const ticket = issueTicket(admin.userId);
        if (!ticket) {
          sendJson(res, 503, { ok: false, error: 'service_auth_not_configured' });
          return true;
        }
        authorizer.recordLoginEvent(admin.userId, '2fa_verified', true, null, req);
        sendJson(res, 200, { ok: true, ticket, expiresIn: 43200, data: { ticket, expiresIn: 43200 } });
        return true;
      }

      if (sub === '/auth/login-history') {
        if (!isGet && !isPost) return methodNotAllowed();
        const rawTarget = strOrNull(pick(body, query, ['userId', 'user_id']), 64);
        if (rawTarget && !isValidUuid(rawTarget)) return badRequest('invalid_user_id');
        const target = rawTarget ? rawTarget.toLowerCase() : null;
        const admin = await requireSelfOrPerm(target, 'admins.view', { skip2fa: true });
        if (!admin) return true;
        const uid = target || admin.userId;
        await runRpc(res, sendJson, 'admin_list_login_history', {
          p_user_id: uid,
          p_limit: parseLimit(pick(body, query, ['limit']), 30, 200),
        }, (clean) => (Array.isArray(clean) ? clean : []));
        return true;
      }

      if (sub === '/auth/sessions/revoke' || sub === '/admins/revoke-sessions') {
        if (!isPost) return methodNotAllowed();
        const rawTarget = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (rawTarget && !isValidUuid(rawTarget)) return badRequest('invalid_user_id');
        const target = rawTarget ? rawTarget.toLowerCase() : null;
        const admin = await requireSelfOrPerm(target, 'admins.manage', { skip2fa: true });
        if (!admin) return true;
        const uid = target || admin.userId;
        await runRpc(res, sendJson, 'admin_revoke_admin_sessions', {
          p_user_id: uid,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        }, (clean, raw) => {
          authorizer.invalidate(uid);
          if (banGuard && typeof banGuard.setLocalState === 'function') {
            const ts = (raw && (raw.sessions_revoked_at || raw.admin_sessions_revoked_at)) || new Date(nowFn()).toISOString();
            banGuard.setLocalState(uid, { sessions_revoked_at: ts });
          }
          if (uid !== admin.userId) {
            try { disconnectUser(uid, 4004, 'session_revoked'); } catch (_) {}
          }
          return clean;
        });
        return true;
      }

      // ---------- Own profile ----------
      if (sub === '/profile/update') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(null);
        if (!admin) return true;
        const fields = {};
        if (body.username !== undefined) fields.username = cleanText(body.username, 30).toLowerCase();
        const fn = pick(body, null, ['fullName', 'full_name']);
        if (fn !== undefined) fields.full_name = cleanText(fn, 80);
        if (body.bio !== undefined) fields.bio = cleanText(body.bio, 300);
        await runRpc(res, sendJson, 'admin_update_own_profile', {
          p_user_id: admin.userId,
          p_fields: fields,
        });
        return true;
      }

      if (sub === '/profile/security-event') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(null, { skip2fa: true });
        if (!admin) return true;
        const event = cleanText(body.event || 'password_changed', 60) || 'password_changed';
        authorizer.recordLoginEvent(admin.userId, event, true, strOrNull(body.reason, 200), req);
        sendJson(res, 200, { ok: true, recorded: true, data: { recorded: true } });
        return true;
      }

      // ---------- Users & moderation ----------
      if (sub === '/users/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('users.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_list_users_v2', {
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_filter: cleanText(pick(body, query, ['filter', 'status']) || 'all', 30).toLowerCase() || 'all',
          p_sort: cleanText(pick(body, query, ['sort']) || 'newest', 30).toLowerCase() || 'newest',
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        }, (clean) => {
          const base = isPlainObject(clean) ? clean : { total: 0 };
          const rawUsers = Array.isArray(base.users) ? base.users : [];
          const users = rawUsers
            .filter((u) => isPlainObject(u))
            .map((u) => {
              let online = false;
              try { online = Boolean(isOnline(u.id)); } catch (_) {}
              return { ...u, is_online: online };
            });
          return { ...base, users, items: users };
        });
        return true;
      }

      if (sub === '/users/details') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('users.view');
        if (!admin) return true;
        const target = strOrNull(pick(body, query, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        await runRpc(res, sendJson, 'admin_user_details', {
          p_user_id: target.toLowerCase(),
        }, (clean) => {
          let online = false;
          try { online = Boolean(isOnline(target)); } catch (_) {}
          const profile = isPlainObject(clean.profile) ? { ...clean.profile, is_online: online } : clean.profile;
          return { ...clean, profile, user: profile, is_online: online };
        });
        return true;
      }

      if (sub === '/users/update') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('users.edit');
        if (!admin) return true;
        const target = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const fields = {};
        if (body.username !== undefined) fields.username = cleanText(body.username, 30).toLowerCase();
        const fn = pick(body, null, ['fullName', 'full_name']);
        if (fn !== undefined) fields.full_name = cleanText(fn, 80);
        if (body.bio !== undefined) fields.bio = cleanText(body.bio, 300);
        if (body.phone !== undefined) fields.phone = cleanText(body.phone, 30);
        if (isPlainObject(body.fields)) {
          if (body.fields.username !== undefined) fields.username = cleanText(body.fields.username, 30).toLowerCase();
          if (body.fields.full_name !== undefined) fields.full_name = cleanText(body.fields.full_name, 80);
          if (body.fields.bio !== undefined) fields.bio = cleanText(body.fields.bio, 300);
          if (body.fields.phone !== undefined) fields.phone = cleanText(body.fields.phone, 30);
        }
        await runRpc(res, sendJson, 'admin_update_user_profile', {
          p_user_id: target.toLowerCase(),
          p_fields: fields,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/users/moderate' || sub === '/users/status') {
        if (!isPost) return methodNotAllowed();
        const target = strOrNull(pick(body, null, ['userId', 'user_id', 'targetUserId']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const m = normalizeModeration(body);
        if (!['ban', 'unban', 'restore_all', 'suspend', 'restore', 'restrict', 'unrestrict'].includes(m.action)) {
          return badRequest('invalid_moderation_action');
        }
        const admin = await requirePerm(moderatePermission(m));
        if (!admin) return true;
        await runModerateRpc(res, sendJson, admin, target.toLowerCase(), m);
        return true;
      }

      if (sub === '/users/ban') {
        if (!isPost) return methodNotAllowed();
        const target = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const uid = target.toLowerCase();
        const isUnban = body.banned === false;
        const duration = parseNullableInt(pick(body, null, ['durationMinutes', 'duration_minutes']));
        const rawBanType = cleanText(pick(body, null, ['banType', 'ban_type']), 20).toLowerCase();
        const btype = rawBanType === 'temporary' || rawBanType === 'temporary_ban'
          ? 'temporary'
          : rawBanType === 'permanent' || rawBanType === 'permanent_ban'
          ? 'permanent'
          : (duration !== null ? 'temporary' : 'permanent');
        const perm = isUnban
          ? 'users.unban'
          : (btype === 'permanent' ? 'users.ban.perm' : 'users.ban.temp');
        const admin = await requirePerm(perm);
        if (!admin) return true;
        if (!isUnban && btype === 'temporary' && (!Number.isInteger(duration) || duration < 1 || duration > 5256000)) {
          return badRequest('invalid_ban_duration');
        }
        const m = {
          action: isUnban ? (body.restoreAll === true ? 'restore_all' : 'unban') : 'ban',
          btype,
          duration: btype === 'permanent' ? null : duration,
          durationRaw: duration,
          features: [],
          reason: strOrNull(pick(body, null, ['reason']), 500),
          notes: strOrNull(body.notes, 1000),
          confirmPermanent: body.confirmPermanent === true,
        };
        await runRpc(res, sendJson, 'admin_moderate_user', {
          p_user_id: uid,
          p_action: m.action,
          p_ban_type: m.btype,
          p_duration_minutes: m.duration,
          p_features: [],
          p_reason: m.reason,
          p_notes: m.notes,
          p_actor: admin.userId,
          p_confirm_permanent: m.confirmPermanent,
          p_actor_role: admin.role,
        }, (clean) => {
          const u = isPlainObject(clean) ? clean : {};
          applyModerationSideEffects(uid, u);
          return {
            ...u,
            user_id: uid,
            is_banned: Boolean(u.is_banned),
            ban_reason: u.ban_reason || null,
            banned_at: u.banned_at || null,
            user: u,
          };
        });
        return true;
      }

      if (sub === '/users/unban') {
        if (!isPost) return methodNotAllowed();
        const target = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const admin = await requirePerm('users.unban');
        if (!admin) return true;
        const uid = target.toLowerCase();
        const restoreAll = body.restoreAll === true || body.restore_all === true;
        await runRpc(res, sendJson, 'admin_moderate_user', {
          p_user_id: uid,
          p_action: restoreAll ? 'restore_all' : 'unban',
          p_ban_type: 'temporary',
          p_duration_minutes: null,
          p_features: [],
          p_reason: strOrNull(pick(body, null, ['reason', 'note']), 500),
          p_notes: strOrNull(body.notes, 1000),
          p_actor: admin.userId,
          p_confirm_permanent: false,
          p_actor_role: admin.role,
        }, (clean) => {
          const u = isPlainObject(clean) ? clean : {};
          if (banGuard && typeof banGuard.setLocalState === 'function') {
            banGuard.setLocalState(uid, u.is_banned !== undefined ? u : {
              is_banned: false, account_status: restoreAll ? 'active' : u.account_status,
              restrictions: restoreAll ? {} : (u.restrictions || {}),
            });
          }
          return {
            ...u,
            user_id: uid,
            is_banned: Boolean(u.is_banned),
            ban_reason: u.ban_reason || null,
            banned_at: u.banned_at || null,
            user: u,
          };
        });
        return true;
      }

      if (sub === '/users/sessions/revoke') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('users.suspend');
        if (!admin) return true;
        const target = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const uid = target.toLowerCase();
        const rawR = await rpc('admin_revoke_user_sessions', {
          p_user_id: uid,
          p_actor: admin.userId,
          p_reason: strOrNull(body.reason, 500),
          p_actor_role: admin.role,
        });
        if (!rawR || !rawR.ok) {
          const mapped = mapRpcError(rawR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const rawData = rawR.data || {};
        const firebaseUid = rawData.firebase_uid || null;
        revokeFirebaseForUser(uid, firebaseUid).catch(() => {});
        if (banGuard && typeof banGuard.setLocalState === 'function') {
          banGuard.setLocalState(uid, {
            sessions_revoked_at: rawData.sessions_revoked_at || new Date(nowFn()).toISOString(),
          });
        }
        try { disconnectUser(uid, 4004, 'session_revoked'); } catch (_) {}
        sendEnvelope(res, sendJson, cleanRpcData(rawData));
        return true;
      }

      if (sub === '/users/ban-history') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('users.view');
        if (!admin) return true;
        const rawTarget = strOrNull(pick(body, query, ['userId', 'user_id']), 64);
        if (rawTarget && !isValidUuid(rawTarget)) return badRequest('invalid_user_id');
        await runRpc(res, sendJson, 'admin_list_ban_history', {
          p_user_id: rawTarget ? rawTarget.toLowerCase() : null,
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      if (sub === '/ban/sweep-expired') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('users.ban.temp');
        if (!admin) return true;
        const r = await rpc('admin_expire_due_bans', {});
        if (!r || !r.ok) {
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        if (banGuard && typeof banGuard.refreshAllBanned === 'function') {
          await banGuard.refreshAllBanned().catch(() => {});
        }
        sendEnvelope(res, sendJson, cleanRpcData(r.data || {}));
        return true;
      }

      if (sub === '/ban/reason-presets') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('users.view');
        if (!admin) return true;
        const data = {
          presets: BAN_REASON_PRESETS,
          types: BAN_TYPES,
          durations: DURATION_PRESETS,
          permissions: ALL_PERMISSIONS.slice(),
          roles: ROLES.slice(),
        };
        sendJson(res, 200, { ok: true, ...data, data });
        return true;
      }

      // ---------- Appeals ----------
      if (sub === '/appeals/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('appeals.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_list_appeals', {
          p_status: cleanText(pick(body, query, ['status']) || 'all', 20).toLowerCase() || 'all',
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      if (sub === '/appeals/review') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('appeals.review');
        if (!admin) return true;
        const appealId = strOrNull(pick(body, null, ['appealId', 'appeal_id']), 64);
        if (!appealId || !isValidUuid(appealId)) return badRequest('invalid_appeal_id');
        const decision = normalizeDecision(body.decision);
        if (!decision) return badRequest('invalid_decision');
        if (decision === 'reject' && !strOrNull(pick(body, null, ['note', 'adminNote', 'admin_note']), 1000)) {
          return badRequest('note_required_for_reject');
        }
        await runRpc(res, sendJson, 'admin_review_appeal', {
          p_appeal_id: appealId.toLowerCase(),
          p_decision: decision,
          p_note: strOrNull(pick(body, null, ['note', 'adminNote', 'admin_note']), 1000),
          p_actor: admin.userId,
          p_actor_role: admin.role,
        }, (clean) => {
          if (clean && isPlainObject(clean.user)) {
            const uid = clean.user.id || clean.appeal?.user_id;
            if (uid && banGuard && typeof banGuard.setLocalState === 'function') {
              banGuard.setLocalState(uid, clean.user);
            }
          }
          return clean;
        });
        return true;
      }

      // ---------- Legacy Pro endpoints (kept for backward compatibility) ----------
      if (sub === '/orders/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.view');
        if (!admin) return true;
        const status = parseOrderStatusFilter(pick(body, query, ['status']));
        if (status === undefined) return badRequest('invalid_status');
        await runRpc(res, sendJson, 'admin_list_pro_orders', {
          p_status: status,
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_search: strOrNull(pick(body, query, ['search']), 80),
        }, (clean) => (Array.isArray(clean) ? clean : []), { legacyData: true });
        return true;
      }

      if (sub === '/orders/review') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.review');
        if (!admin) return true;
        const orderId = strOrNull(pick(body, null, ['orderId', 'order_id']), 64);
        const decision = normalizeDecision(body.decision);
        if (!orderId || !isValidUuid(orderId)) return badRequest('invalid_order_id');
        if (!decision) return badRequest('invalid_decision');
        await runRpc(res, sendJson, 'admin_review_pro_order', {
          p_order_id: orderId.toLowerCase(),
          p_decision: decision,
          p_review_note: strOrNull(pick(body, null, ['note', 'reviewNote', 'review_note']), 500),
          p_actor: admin.userId,
        });
        return true;
      }

      if (sub === '/badges/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.view');
        if (!admin) return true;
        const status = parseBadgeStatusFilter(pick(body, query, ['status']));
        if (status === undefined) return badRequest('invalid_badge_status');
        await runRpc(res, sendJson, 'admin_list_badge_requests', {
          p_status: status,
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
        }, (clean) => (Array.isArray(clean) ? clean : []), { legacyData: true });
        return true;
      }

      if (sub === '/badges/review') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.manage');
        if (!admin) return true;
        const userId = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        const decision = normalizeDecision(body.decision);
        const badgeRaw = cleanText(pick(body, null, ['badgeType', 'badge_type']), 16).toLowerCase();
        if (!userId || !isValidUuid(userId)) return badRequest('invalid_user_id');
        if (!decision) return badRequest('invalid_decision');
        if (badgeRaw && !BADGE_TYPES.includes(badgeRaw)) return badRequest('invalid_badge_type');
        await runRpc(res, sendJson, 'admin_review_badge_request', {
          p_user_id: userId.toLowerCase(),
          p_decision: decision,
          p_review_note: strOrNull(pick(body, null, ['note', 'reviewNote', 'review_note', 'reviewNote']), 500),
          p_badge_type: badgeRaw || null,
          p_actor: admin.userId,
        });
        return true;
      }

      if (sub === '/entitlements/revoke') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('memberships.manage');
        if (!admin) return true;
        const userId = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        const productId = strOrNull(pick(body, null, ['productId', 'product_id']), 80);
        if (!userId || !isValidUuid(userId) || !productId) {
          sendJson(res, 400, { ok: false, error: 'invalid_entitlement_target' });
          return true;
        }
        await runRpc(res, sendJson, 'admin_revoke_pro_entitlement', {
          p_user_id: userId.toLowerCase(),
          p_product_id: productId,
          p_reason: strOrNull(body.reason, 500),
          p_actor: admin.userId,
        });
        return true;
      }

      if (sub === '/plans/price') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(['store.manage', 'memberships.manage']);
        if (!admin) return true;
        const productId = strOrNull(pick(body, null, ['productId', 'product_id']), 80);
        const price = parsePriceBdt(pick(body, null, ['priceBdt', 'price_bdt', 'price']));
        if (!productId || price === null) return badRequest('invalid_price');
        await runRpc(res, sendJson, 'admin_set_pro_plan_price', {
          p_product_id: productId,
          p_price_bdt: price,
          p_actor: admin.userId,
        });
        return true;
      }

      if (sub === '/audit') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('audit.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_list_pro_audit_logs', {
          p_limit: parseLimit(pick(body, query, ['limit']), 100, 500),
        }, (clean) => (Array.isArray(clean) ? clean : []), { legacyData: true });
        return true;
      }

      if (sub === '/sweep') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(['payments.review', 'memberships.manage']);
        if (!admin) return true;
        await runRpc(res, sendJson, 'sweep_expired_pro_orders', {}, undefined, { legacyData: true });
        rpc('admin_expire_due_bans', {}).catch(() => {});
        if (banGuard && typeof banGuard.refreshAllBanned === 'function') {
          setTimeout(() => banGuard.refreshAllBanned().catch(() => {}), 50).unref();
        }
        return true;
      }

      // ---------- Verification & badges ----------
      if (sub === '/verification/stats') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_badge_stats', {});
        return true;
      }

      if (sub === '/verification/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.view');
        if (!admin) return true;
        const status = cleanText(pick(body, query, ['status']) || 'all', 20).toLowerCase() || 'all';
        if (!['all', 'pending', 'approved', 'rejected', 'not_requested'].includes(status)) {
          return badRequest('invalid_badge_status');
        }
        const btRaw = cleanText(pick(body, query, ['badgeType', 'badge_type', 'badge']), 16).toLowerCase();
        if (btRaw && btRaw !== 'all' && !BADGE_TYPES.includes(btRaw)) return badRequest('invalid_badge_type');
        await runRpc(res, sendJson, 'admin_list_badges_v2', {
          p_status: status,
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_badge_type: btRaw && btRaw !== 'all' ? btRaw : null,
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      if (sub === '/verification/review') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.manage');
        if (!admin) return true;
        const userId = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        const decision = normalizeDecision(body.decision);
        const btRaw = cleanText(pick(body, null, ['badgeType', 'badge_type']), 16).toLowerCase();
        if (!userId || !isValidUuid(userId)) return badRequest('invalid_user_id');
        if (!decision) return badRequest('invalid_decision');
        if (btRaw && !BADGE_TYPES.includes(btRaw)) return badRequest('invalid_badge_type');
        await runRpc(res, sendJson, 'admin_review_badge_request', {
          p_user_id: userId.toLowerCase(),
          p_decision: decision,
          p_review_note: strOrNull(pick(body, null, ['note', 'reviewNote', 'review_note']), 500),
          p_badge_type: btRaw || null,
          p_actor: admin.userId,
        });
        return true;
      }

      if (sub === '/verification/assign' || sub === '/badges/assign') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.manage');
        if (!admin) return true;
        const userId = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        const bt = cleanText(pick(body, null, ['badgeType', 'badge_type']) || 'blue', 16).toLowerCase() || 'blue';
        if (!userId || !isValidUuid(userId)) return badRequest('invalid_user_id');
        if (!BADGE_TYPES.includes(bt)) return badRequest('invalid_badge_type');
        await runRpc(res, sendJson, 'admin_assign_badge', {
          p_user_id: userId.toLowerCase(),
          p_badge_type: bt,
          p_note: strOrNull(pick(body, null, ['note', 'reason']), 500),
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/verification/revoke' || sub === '/badges/revoke') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.manage');
        if (!admin) return true;
        const userId = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (!userId || !isValidUuid(userId)) return badRequest('invalid_user_id');
        await runRpc(res, sendJson, 'admin_revoke_badge', {
          p_user_id: userId.toLowerCase(),
          p_reason: strOrNull(pick(body, null, ['reason', 'note']), 500),
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/verification/history') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('badges.view');
        if (!admin) return true;
        const rawTarget = strOrNull(pick(body, query, ['userId', 'user_id']), 64);
        if (rawTarget && !isValidUuid(rawTarget)) return badRequest('invalid_user_id');
        await runRpc(res, sendJson, 'admin_badge_history', {
          p_user_id: rawTarget ? rawTarget.toLowerCase() : null,
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      // ---------- Store ----------
      if (sub === '/store/products') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('store.view');
        if (!admin) return true;
        const incRaw = pick(body, query, ['includeInactive', 'include_inactive']);
        const includeInactive = incRaw === undefined ? true : !(incRaw === false || incRaw === 'false' || incRaw === 0);
        await runRpc(res, sendJson, 'admin_list_products', {
          p_category: strOrNull(pick(body, query, ['category']), 30),
          p_include_inactive: includeInactive,
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
        });
        return true;
      }

      if (sub === '/store/product-upsert') {
        if (!isPost && method !== 'PUT') return methodNotAllowed();
        const admin = await requirePerm('store.manage');
        if (!admin) return true;
        const src = isPlainObject(body.product) ? { ...body, ...body.product } : body;
        const product = {};
        for (const k of PRODUCT_FIELDS) {
          if (src[k] !== undefined) product[k] = src[k];
        }
        if (src.productType !== undefined && product.product_type === undefined) product.product_type = src.productType;
        if (src.priceBdt !== undefined && product.price_bdt === undefined) product.price_bdt = src.priceBdt;
        if (src.durationDays !== undefined && product.duration_days === undefined) product.duration_days = src.durationDays;
        if (src.badgeType !== undefined && product.badge_type === undefined) product.badge_type = src.badgeType;
        if (src.sortOrder !== undefined && product.sort_order === undefined) product.sort_order = src.sortOrder;
        if (src.isActive !== undefined && product.is_active === undefined) product.is_active = src.isActive;
        if (src.imageUrl !== undefined && product.image_url === undefined) product.image_url = src.imageUrl;

        if (product.id !== undefined) {
          product.id = cleanText(product.id, 80).toLowerCase();
          if (!/^[a-z0-9_]{2,80}$/.test(product.id)) return badRequest('invalid_product_id');
        }
        if (product.category !== undefined && product.category !== null) {
          product.category = cleanText(product.category, 30).toLowerCase();
          if (!PRODUCT_CATEGORIES.includes(product.category)) return badRequest('invalid_category');
        }
        if (product.price_bdt !== undefined) {
          const p = parsePriceBdt(product.price_bdt);
          if (p === null) return badRequest('invalid_price');
          product.price_bdt = p;
        }
        if (product.duration_days !== undefined) {
          if (product.duration_days === null || product.duration_days === '') {
            product.duration_days = null;
          } else {
            const d = Number(product.duration_days);
            if (!Number.isInteger(d) || d < 1 || d > 36500) return badRequest('invalid_duration_days');
            product.duration_days = d;
          }
        }
        if (product.badge_type !== undefined) {
          const bt = product.badge_type === null ? '' : cleanText(product.badge_type, 16).toLowerCase();
          if (!bt || bt === 'none') product.badge_type = null;
          else if (BADGE_TYPES.includes(bt)) product.badge_type = bt;
          else return badRequest('invalid_badge_type');
        }
        if (product.image_url !== undefined) {
          const img = strOrNull(product.image_url, 1000);
          if (img && !/^https:\/\//i.test(img)) return badRequest('invalid_image_url');
          product.image_url = img;
        }
        if (product.sort_order !== undefined && product.sort_order !== null) {
          const so = Number(product.sort_order);
          if (!Number.isFinite(so)) return badRequest('invalid_sort_order');
          product.sort_order = Math.round(so);
        }
        if (product.is_active !== undefined) product.is_active = Boolean(product.is_active);

        await runRpc(res, sendJson, 'admin_upsert_product', {
          p_product: product,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/store/product-active') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('store.manage');
        if (!admin) return true;
        const productId = cleanText(pick(body, null, ['productId', 'product_id']), 80).toLowerCase();
        if (!productId) return badRequest('invalid_product_id');
        const active = pick(body, null, ['active', 'is_active']);
        if (active === undefined) return badRequest('invalid_active');
        await runRpc(res, sendJson, 'admin_set_product_active', {
          p_product_id: productId,
          p_active: Boolean(active),
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/store/product-delete' || sub === '/store/product-archive') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('store.manage');
        if (!admin) return true;
        const productId = cleanText(pick(body, null, ['productId', 'product_id']), 80).toLowerCase();
        if (!productId) return badRequest('invalid_product_id');
        let hard = false;
        if (sub === '/store/product-delete') {
          const h = pick(body, null, ['hardDelete', 'hard_delete']);
          hard = h === undefined ? true : Boolean(h);
        }
        await runRpc(res, sendJson, 'admin_archive_or_delete_product', {
          p_product_id: productId,
          p_hard_delete: hard,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      // ---------- Memberships ----------
      if (sub === '/memberships/overview') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('memberships.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_membership_stats', {});
        return true;
      }

      if (sub === '/memberships/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('memberships.view');
        if (!admin) return true;
        const catRaw = pick(body, query, ['category']);
        await runRpc(res, sendJson, 'admin_list_entitlements_v2', {
          p_status: cleanText(pick(body, query, ['status']) || 'all', 20).toLowerCase() || 'all',
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
          p_category: catRaw !== undefined ? (strOrNull(catRaw, 30) || 'all') : 'membership',
        });
        return true;
      }

      if (sub === '/memberships/revoke') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('memberships.manage');
        if (!admin) return true;
        const userId = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        const productId = strOrNull(pick(body, null, ['productId', 'product_id']), 80);
        if (!userId || !isValidUuid(userId) || !productId) {
          sendJson(res, 400, { ok: false, error: 'invalid_entitlement_target' });
          return true;
        }
        await runRpc(res, sendJson, 'admin_revoke_pro_entitlement', {
          p_user_id: userId.toLowerCase(),
          p_product_id: productId,
          p_reason: strOrNull(body.reason, 500),
          p_actor: admin.userId,
        });
        return true;
      }

      // ---------- Payments ----------
      if (sub === '/payments/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.view');
        if (!admin) return true;
        const statusRaw = cleanText(pick(body, query, ['status']), 20).toUpperCase();
        if (statusRaw && statusRaw !== 'ALL' && !['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED'].includes(statusRaw)) {
          return badRequest('invalid_status');
        }
        const methodRaw = cleanText(pick(body, query, ['method', 'paymentMethod', 'payment_method']), 20).toLowerCase();
        if (methodRaw && methodRaw !== 'all' && !['bkash', 'nagad'].includes(methodRaw)) {
          return badRequest('invalid_payment_method');
        }
        await runRpc(res, sendJson, 'admin_list_orders_v2', {
          p_status: statusRaw && statusRaw !== 'ALL' ? statusRaw : null,
          p_method: methodRaw && methodRaw !== 'all' ? methodRaw : null,
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_from: strOrNull(pick(body, query, ['from', 'dateFrom']), 40),
          p_to: strOrNull(pick(body, query, ['to', 'dateTo']), 40),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        }, (clean) => {
          if (isPlainObject(clean)) {
            const items = Array.isArray(clean.items) ? clean.items : (Array.isArray(clean.orders) ? clean.orders : []);
            return { ...clean, items, orders: items };
          }
          return clean;
        });
        return true;
      }

      if (sub === '/payments/details') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.view');
        if (!admin) return true;
        const orderId = strOrNull(pick(body, query, ['orderId', 'order_id']), 64);
        if (!orderId || !isValidUuid(orderId)) return badRequest('invalid_order_id');
        await runRpc(res, sendJson, 'admin_order_details', { p_order_id: orderId.toLowerCase() });
        return true;
      }

      if (sub === '/payments/review') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.review');
        if (!admin) return true;
        const orderId = strOrNull(pick(body, null, ['orderId', 'order_id']), 64);
        const decision = normalizeDecision(body.decision);
        if (!orderId || !isValidUuid(orderId)) return badRequest('invalid_order_id');
        if (!decision) return badRequest('invalid_decision');
        await runRpc(res, sendJson, 'admin_review_pro_order', {
          p_order_id: orderId.toLowerCase(),
          p_decision: decision,
          p_review_note: strOrNull(pick(body, null, ['note', 'reviewNote', 'review_note']), 500),
          p_actor: admin.userId,
        });
        return true;
      }

      if (sub === '/payments/request-info') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.review');
        if (!admin) return true;
        const orderId = strOrNull(pick(body, null, ['orderId', 'order_id']), 64);
        if (!orderId || !isValidUuid(orderId)) return badRequest('invalid_order_id');
        const note = strOrNull(pick(body, null, ['note', 'message']), 500);
        if (!note) return badRequest('note_required');
        await runRpc(res, sendJson, 'admin_request_order_info', {
          p_order_id: orderId.toLowerCase(),
          p_note: note,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/payments/revenue') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('payments.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_payment_analytics', {
          p_from: strOrNull(pick(body, query, ['from', 'dateFrom']), 40),
          p_to: strOrNull(pick(body, query, ['to', 'dateTo']), 40),
        });
        return true;
      }

      // ---------- Reports ----------
      if (sub === '/reports/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('reports.view');
        if (!admin) return true;
        const status = cleanText(pick(body, query, ['status']) || 'all', 20).toLowerCase() || 'all';
        if (!['all', 'pending', 'reviewing', 'resolved', 'rejected'].includes(status)) {
          return badRequest('invalid_report_status');
        }
        const ttRaw = cleanText(pick(body, query, ['targetType', 'target_type']), 30).toLowerCase();
        if (ttRaw && ttRaw !== 'all' && !['user', 'message', 'group', 'story', 'profile_picture'].includes(ttRaw)) {
          return badRequest('invalid_target_type');
        }
        await runRpc(res, sendJson, 'admin_list_reports', {
          p_status: status,
          p_target_type: ttRaw && ttRaw !== 'all' ? ttRaw : null,
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      if (sub === '/reports/review') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('reports.manage');
        if (!admin) return true;
        const reportId = strOrNull(pick(body, null, ['reportId', 'report_id']), 64);
        if (!reportId || !isValidUuid(reportId)) return badRequest('invalid_report_id');
        const decision = cleanText(body.decision, 20).toLowerCase();
        if (!['claim', 'resolve', 'reject', 'reopen'].includes(decision)) return badRequest('invalid_decision');
        const action = cleanText(pick(body, null, ['action', 'moderationAction']) || 'none', 40).toLowerCase() || 'none';
        if (!['none', 'restrict_user_messaging', 'ban_user_temp', 'delete_reported_story', 'restrict_group'].includes(action)) {
          return badRequest('invalid_moderation_action');
        }
        await runRpc(res, sendJson, 'admin_review_report', {
          p_report_id: reportId.toLowerCase(),
          p_decision: decision,
          p_note: strOrNull(pick(body, null, ['note', 'resolutionNote']), 1000),
          p_action: action,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        }, (clean) => {
          if (clean && clean.moderation_user_id && isPlainObject(clean.moderation)) {
            applyModerationSideEffects(clean.moderation_user_id, clean.moderation);
          }
          return clean;
        });
        return true;
      }

      if (sub === '/reports/history') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('reports.view');
        if (!admin) return true;
        const reportId = strOrNull(pick(body, query, ['reportId', 'report_id']), 64);
        if (!reportId || !isValidUuid(reportId)) return badRequest('invalid_report_id');
        await runRpc(res, sendJson, 'admin_report_history', {
          p_report_id: reportId.toLowerCase(),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      // ---------- Groups ----------
      if (sub === '/groups/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('groups.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_list_groups', {
          p_filter: cleanText(pick(body, query, ['filter', 'status']) || 'all', 20).toLowerCase() || 'all',
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      if (sub === '/groups/details') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('groups.view');
        if (!admin) return true;
        const groupId = strOrNull(pick(body, query, ['groupId', 'group_id']), 64);
        if (!groupId || !isValidUuid(groupId)) return badRequest('invalid_group_id');
        await runRpc(res, sendJson, 'admin_group_details', { p_group_id: groupId.toLowerCase() });
        return true;
      }

      if (sub === '/groups/moderation') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('groups.manage');
        if (!admin) return true;
        const groupId = strOrNull(pick(body, null, ['groupId', 'group_id']), 64);
        if (!groupId || !isValidUuid(groupId)) return badRequest('invalid_group_id');
        const action = cleanText(body.action, 20).toLowerCase();
        if (!['restrict', 'unrestrict', 'disable', 'enable'].includes(action)) {
          return badRequest('invalid_group_action');
        }
        await runRpc(res, sendJson, 'admin_set_group_moderation', {
          p_group_id: groupId.toLowerCase(),
          p_action: action,
          p_reason: strOrNull(body.reason, 500),
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/groups/history') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('groups.view');
        if (!admin) return true;
        const groupId = strOrNull(pick(body, query, ['groupId', 'group_id']), 64);
        if (!groupId || !isValidUuid(groupId)) return badRequest('invalid_group_id');
        await runRpc(res, sendJson, 'admin_group_history', {
          p_group_id: groupId.toLowerCase(),
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      // ---------- Notifications ----------
      if (sub === '/notifications/create') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('notifications.send');
        if (!admin) return true;

        const title = cleanText(body.title, 200);
        const bodyText = cleanText(body.body || body.message, 4000);
        if (!title) return badRequest('invalid_title');
        if (!bodyText) return badRequest('invalid_body');
        const imageUrl = strOrNull(pick(body, null, ['imageUrl', 'image_url']), 1000);
        const deepLink = strOrNull(pick(body, null, ['deepLink', 'deep_link']), 1000);
        if (imageUrl && !/^https:\/\//i.test(imageUrl)) return badRequest('invalid_image_url');
        if (deepLink && !/^https:\/\//i.test(deepLink)) return badRequest('invalid_deep_link');

        const audience = cleanText(body.audience || 'all', 20).toLowerCase();
        if (!['all', 'selected', 'premium'].includes(audience)) return badRequest('invalid_audience');
        let targetIds = [];
        if (audience === 'selected') {
          const rawIds = Array.isArray(body.targetIds) ? body.targetIds : (Array.isArray(body.target_ids) ? body.target_ids : null);
          if (!rawIds || rawIds.length < 1 || rawIds.length > 500) return badRequest('target_ids_count_invalid');
          for (const t of rawIds) {
            if (!isValidUuid(t)) return badRequest('invalid_target_ids');
            const low = String(t).toLowerCase();
            if (!targetIds.includes(low)) targetIds.push(low);
          }
        }

        let scheduledIso = null;
        const schedRaw = pick(body, null, ['scheduledAt', 'scheduled_at']);
        if (schedRaw !== undefined && schedRaw !== null && schedRaw !== '') {
          const ms = typeof schedRaw === 'number' ? schedRaw : Date.parse(String(schedRaw));
          if (!Number.isFinite(ms)) return badRequest('invalid_scheduled_at');
          if (ms <= Date.now()) return badRequest('scheduled_time_must_be_future');
          scheduledIso = new Date(ms).toISOString();
        }
        const kindRaw = cleanText(body.kind || 'campaign', 30).toLowerCase();
        const kind = kindRaw === 'announcement' ? 'announcement' : 'campaign';

        await refreshSettings(false);
        if (settingsCache.push_enabled === false) {
          sendJson(res, 409, { ok: false, error: 'push_disabled' });
          return true;
        }
        if (kind === 'announcement' && settingsCache.announcements_enabled === false) {
          sendJson(res, 409, { ok: false, error: 'announcements_disabled' });
          return true;
        }

        const r = await rpc('admin_create_campaign', {
          p_title: title,
          p_body: bodyText,
          p_image_url: imageUrl,
          p_deep_link: deepLink,
          p_audience: audience,
          p_target_ids: targetIds,
          p_scheduled_at: scheduledIso,
          p_kind: kind,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        if (!r || !r.ok) {
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const c = cleanRpcData(r.data);
        if (c && c.status === 'queued' && c.id) {
          const smallSelected = c.audience === 'selected' && Array.isArray(c.target_ids) && c.target_ids.length <= 50;
          if (smallSelected) {
            const execution = await runCampaign(c.id);
            const freshR = await rpc('admin_get_campaign', { p_campaign_id: c.id });
            const freshC = freshR && freshR.ok && isPlainObject(freshR.data) ? cleanRpcData(freshR.data) : c;
            sendJson(res, 200, {
              ...freshC,
              ok: true,
              campaign: freshC,
              execution,
              data: { campaign: freshC, execution },
            });
            return true;
          }
          runCampaign(c.id).catch((err) => logger('campaign background run failed', err && err.message));
        }
        sendJson(res, 200, { ...c, ok: true, campaign: c, data: c });
        return true;
      }

      if (sub === '/notifications/update') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('notifications.send');
        if (!admin) return true;
        const campaignId = strOrNull(pick(body, null, ['campaignId', 'campaign_id']), 64);
        if (!campaignId || !isValidUuid(campaignId)) return badRequest('invalid_campaign_id');
        const rawChanges = isPlainObject(body.changes) ? body.changes : body;
        const changes = {};
        for (const k of CAMPAIGN_FIELDS) {
          if (rawChanges[k] !== undefined) changes[k] = rawChanges[k];
        }
        if (rawChanges.imageUrl !== undefined && changes.image_url === undefined) changes.image_url = rawChanges.imageUrl;
        if (rawChanges.deepLink !== undefined && changes.deep_link === undefined) changes.deep_link = rawChanges.deepLink;
        if (rawChanges.scheduledAt !== undefined && changes.scheduled_at === undefined) changes.scheduled_at = rawChanges.scheduledAt;
        if (changes.title !== undefined) {
          changes.title = cleanText(changes.title, 200);
          if (!changes.title) return badRequest('invalid_title');
        }
        if (changes.body !== undefined) {
          changes.body = cleanText(changes.body, 4000);
          if (!changes.body) return badRequest('invalid_body');
        }
        for (const key of ['image_url', 'deep_link']) {
          if (changes[key] !== undefined) {
            const v = strOrNull(changes[key], 1000);
            if (v && !/^https:\/\//i.test(v)) {
              return badRequest(key === 'image_url' ? 'invalid_image_url' : 'invalid_deep_link');
            }
            changes[key] = v;
          }
        }
        if (changes.audience !== undefined) {
          changes.audience = cleanText(changes.audience, 20).toLowerCase();
          if (!['all', 'selected', 'premium'].includes(changes.audience)) return badRequest('invalid_audience');
        }
        if (changes.scheduled_at !== undefined) {
          if (changes.scheduled_at === null || changes.scheduled_at === '') {
            return badRequest('scheduled_time_must_be_future');
          }
          const ms = typeof changes.scheduled_at === 'number' ? changes.scheduled_at : Date.parse(String(changes.scheduled_at));
          if (!Number.isFinite(ms)) return badRequest('invalid_scheduled_at');
          if (ms <= Date.now()) return badRequest('scheduled_time_must_be_future');
          changes.scheduled_at = new Date(ms).toISOString();
        }
        await runRpc(res, sendJson, 'admin_update_campaign', {
          p_campaign_id: campaignId.toLowerCase(),
          p_changes: changes,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        return true;
      }

      if (sub === '/notifications/cancel') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('notifications.send');
        if (!admin) return true;
        const campaignId = strOrNull(pick(body, null, ['campaignId', 'campaign_id']), 64);
        if (!campaignId || !isValidUuid(campaignId)) return badRequest('invalid_campaign_id');
        const cid = campaignId.toLowerCase();
        cancelledIds.add(cid);
        const r = await rpc('admin_cancel_campaign', {
          p_campaign_id: cid,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        if (!r || !r.ok) {
          cancelledIds.delete(cid);
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        sendEnvelope(res, sendJson, cleanRpcData(r.data));
        return true;
      }

      if (sub === '/notifications/run') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('notifications.send');
        if (!admin) return true;
        const campaignId = strOrNull(pick(body, null, ['campaignId', 'campaign_id']), 64);
        if (!campaignId || !isValidUuid(campaignId)) return badRequest('invalid_campaign_id');
        const exec = await runCampaign(campaignId.toLowerCase());
        if (exec.ok === false && !exec.skipped) {
          const status = exec.status >= 400 && exec.status < 600 ? exec.status : 500;
          sendJson(res, status, { ok: false, error: exec.error || 'campaign_run_failed' });
          return true;
        }
        sendJson(res, 200, { ...exec, ok: true, data: exec });
        return true;
      }

      if (sub === '/notifications/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('notifications.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_list_campaigns', {
          p_status: cleanText(pick(body, query, ['status']) || 'all', 20).toLowerCase() || 'all',
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        });
        return true;
      }

      if (sub === '/notifications/stats') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('notifications.view');
        if (!admin) return true;
        const campaignId = strOrNull(pick(body, query, ['campaignId', 'campaign_id']), 64);
        if (!campaignId || !isValidUuid(campaignId)) return badRequest('invalid_campaign_id');
        await runRpc(res, sendJson, 'admin_get_campaign', {
          p_campaign_id: campaignId.toLowerCase(),
        }, (clean) => (isPlainObject(clean) ? { ...clean, campaign: clean } : clean));
        return true;
      }

      // ---------- Dashboard & analytics ----------
      if (sub === '/dashboard' || sub === '/dashboard/stats') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('dashboard.view');
        if (!admin) return true;
        let onlineCount = 0;
        try { onlineCount = Number(getOnlineCount()) || 0; } catch (_) {}
        const hasServiceToken = (() => {
          try { return Boolean(typeof supabaseApi.serviceToken === 'function' && supabaseApi.serviceToken()); } catch (_) { return false; }
        })();
        await runRpc(res, sendJson, 'admin_dashboard_stats', {
          p_from: strOrNull(pick(body, query, ['from', 'dateFrom']), 40),
          p_to: strOrNull(pick(body, query, ['to', 'dateTo']), 40),
          p_online_count: onlineCount,
        }, (clean) => {
          const out = { ...clean };
          if (isPlainObject(out.stats)) out.stats = { ...out.stats, online_users: onlineCount };
          if (isPlainObject(out.totals)) out.totals = { ...out.totals, online_users: onlineCount };
          out.systemHealth = {
            signaling: 'ok',
            database: 'ok',
            pushConfigured: Boolean(firebaseApi && firebaseApi.serviceAccountExists),
            serviceAuthConfigured: hasServiceToken,
            banGuard: banGuard && typeof banGuard.getStatus === 'function' ? banGuard.getStatus() : null,
          };
          return out;
        });
        return true;
      }

      if (sub === '/analytics' || sub === '/analytics/overview') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('analytics.view');
        if (!admin) return true;
        await runRpc(res, sendJson, 'admin_analytics', {
          p_from: strOrNull(pick(body, query, ['from', 'dateFrom']), 40),
          p_to: strOrNull(pick(body, query, ['to', 'dateTo']), 40),
        });
        return true;
      }

      // ---------- Settings ----------
      if (sub === '/settings/get') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('settings.view');
        if (!admin) return true;
        const r = await rpc('admin_get_settings', {});
        if (!r || !r.ok) {
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const clean = isPlainObject(r.data) ? cleanRpcData(r.data) : {};
        const inner = isPlainObject(clean.settings) ? clean.settings : clean;
        settingsCache = { ...settingsCache, ...inner };
        settingsLoadedAt = nowFn();
        const merged = { ...inner, settings: inner };
        sendEnvelope(res, sendJson, merged);
        return true;
      }

      if (sub === '/settings/set') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('settings.manage');
        if (!admin) return true;
        const explicit = isPlainObject(body.settings) ? body.settings : (isPlainObject(body.changes) ? body.changes : null);
        const changes = {};
        if (explicit) {
          for (const k of Object.keys(explicit)) {
            if (!SETTINGS_KEYS.includes(k)) return badRequest(`unknown_setting:${k}`);
            changes[k] = explicit[k];
          }
        } else {
          for (const k of SETTINGS_KEYS) {
            if (body[k] !== undefined) changes[k] = body[k];
          }
        }
        if (Object.keys(changes).length === 0) return badRequest('no_settings_changes');
        if (changes.features !== undefined && !isPlainObject(changes.features)) return badRequest('invalid_features');
        if (changes.session_policy !== undefined && !isPlainObject(changes.session_policy)) return badRequest('invalid_session_policy');
        if (changes.security_policy !== undefined && !isPlainObject(changes.security_policy)) return badRequest('invalid_security_policy');

        const r = await rpc('admin_set_settings', {
          p_changes: changes,
          p_actor: admin.userId,
          p_actor_role: admin.role,
        });
        if (!r || !r.ok) {
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const clean = isPlainObject(r.data) ? cleanRpcData(r.data) : { ...changes };
        const inner = isPlainObject(clean.settings) ? clean.settings : clean;
        settingsCache = { ...settingsCache, ...inner };
        settingsLoadedAt = nowFn();
        sendEnvelope(res, sendJson, { ...inner, settings: inner });
        return true;
      }

      // ---------- Administrators ----------
      if (sub === '/admins/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('admins.view');
        if (!admin) return true;
        const envIds = parseAdminEnvIds(env);
        await runRpc(res, sendJson, 'admin_list_admins', {}, (clean) => {
          const items = Array.isArray(clean.items) ? clean.items.slice()
            : (Array.isArray(clean.admins) ? clean.admins.slice() : []);
          const seen = new Set();
          for (const it of items) {
            const uid = String(it.user_id || it.id || '').toLowerCase();
            if (uid) seen.add(uid);
            it.is_env_owner = envIds.has(uid);
          }
          for (const envId of envIds) {
            if (!seen.has(envId)) {
              items.push({
                user_id: envId,
                role: 'OWNER',
                permissions: ALL_PERMISSIONS.slice(),
                is_env_owner: true,
                username: null,
              });
            }
          }
          return {
            ...clean,
            items,
            admins: items,
            envOwners: Array.from(envIds),
            permissionCatalog: ALL_PERMISSIONS.slice(),
            roleDefaults: ROLE_PERMISSIONS,
            roles: ROLES.slice(),
          };
        });
        return true;
      }

      if (sub === '/admins/details') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('admins.view');
        if (!admin) return true;
        const target = strOrNull(pick(body, query, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const uid = target.toLowerCase();
        const [detailsR, loginR, accessR] = await Promise.all([
          rpc('admin_user_details', { p_user_id: uid }),
          rpc('admin_list_login_history', { p_user_id: uid, p_limit: 30 }),
          rpc('admin_get_access', { p_user_id: uid }),
        ]);
        if (!detailsR || !detailsR.ok) {
          const mapped = mapRpcError(detailsR);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const d = cleanRpcData(detailsR.data || {});
        const loginHistory = loginR && loginR.ok && Array.isArray(loginR.data) ? cleanRpcData(loginR.data) : [];
        const access = accessR && accessR.ok ? cleanRpcData(accessR.data) : null;
        const permissions = (access && Array.isArray(access.permissions)) ? access.permissions : [];
        sendEnvelope(res, sendJson, {
          profile: d.profile || (access && access.profile) || null,
          stats: d.stats || {},
          entitlements: d.entitlements || [],
          recent_orders: d.recent_orders || [],
          ban_history: d.ban_history || [],
          audit: d.audit || [],
          appeals: d.appeals || [],
          access,
          login_history: loginHistory,
          permissions,
        });
        return true;
      }

      if (sub === '/admins/set-role') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm('admins.manage');
        if (!admin) return true;
        const target = strOrNull(pick(body, null, ['userId', 'user_id']), 64);
        if (!target || !isValidUuid(target)) return badRequest('invalid_user_id');
        const uid = target.toLowerCase();
        if (uid === admin.userId) return badRequest('cannot_change_own_role');

        const roleRaw = body.role;
        const role = roleRaw === null || roleRaw === '' ? null : String(roleRaw).trim().toUpperCase();
        if (role !== null && !ROLES.includes(role)) return badRequest('invalid_role');

        const callerIsOwner = admin.role === 'OWNER' || admin.envOwner === true;
        if (role === 'OWNER' && !callerIsOwner) {
          sendJson(res, 403, { ok: false, error: 'only_owner_can_grant_owner' });
          return true;
        }

        let perms = null;
        if (body.permissions !== undefined && body.permissions !== null) {
          if (!Array.isArray(body.permissions)) return badRequest('invalid_permissions');
          for (const p of body.permissions) {
            if (typeof p !== 'string' || !ALL_PERMISSIONS.includes(p)) return badRequest('invalid_permission');
            if (!hasPermission(admin.permissions, p) && !callerIsOwner) {
              sendJson(res, 403, { ok: false, error: `permission_exceeds_caller:${p}` });
              return true;
            }
          }
          perms = Array.from(new Set(body.permissions));
        }
        if (role === null && perms && perms.length > 0) return badRequest('role_required_with_permissions');
        if (!callerIsOwner && role && ROLE_PERMISSIONS[role]) {
          for (const p of ROLE_PERMISSIONS[role]) {
            if (!hasPermission(admin.permissions, p)) {
              sendJson(res, 403, { ok: false, error: `permission_exceeds_caller:${p}` });
              return true;
            }
          }
        }

        await runRpc(res, sendJson, 'admin_set_admin_role', {
          p_user_id: uid,
          p_role: role,
          p_permissions: perms,
          p_actor: admin.userId,
          p_reason: strOrNull(body.reason, 500),
          p_actor_role: admin.role,
        }, (clean) => {
          authorizer.invalidate(uid);
          return clean;
        });
        return true;
      }

      // ---------- Audit ----------
      if (sub === '/audit/list') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('audit.view');
        if (!admin) return true;
        const rawActor = strOrNull(pick(body, query, ['actor', 'actorId', 'actor_id', 'adminId']), 64);
        if (rawActor && !isValidUuid(rawActor)) return badRequest('invalid_actor_id');
        const action = cleanText(pick(body, query, ['action']), 80);
        await runRpc(res, sendJson, 'admin_list_audit_v2', {
          p_action: action && action.toLowerCase() !== 'all' ? action : null,
          p_search: strOrNull(pick(body, query, ['search', 'q']), 80),
          p_actor: rawActor ? rawActor.toLowerCase() : null,
          p_limit: parseLimit(pick(body, query, ['limit']), 50, 200),
          p_offset: parseOffset(pick(body, query, ['offset'])),
        }, (clean) => {
          if (isPlainObject(clean)) {
            const logs = Array.isArray(clean.logs) ? clean.logs : (Array.isArray(clean.items) ? clean.items : []);
            return { ...clean, logs, items: logs };
          }
          return clean;
        });
        return true;
      }

      if (sub === '/audit/actions') {
        if (!isGet && !isPost) return methodNotAllowed();
        const admin = await requirePerm('audit.view');
        if (!admin) return true;
        const r = await rpc('admin_audit_actions', {});
        if (!r || !r.ok) {
          const mapped = mapRpcError(r);
          sendJson(res, mapped.status, mapped.body);
          return true;
        }
        const arr = Array.isArray(r.data) ? cleanRpcData(r.data) : [];
        sendJson(res, 200, { ok: true, actions: arr, items: arr, data: arr });
        return true;
      }

      // ---------- Media upload (Supabase Storage admin-media bucket) ----------
      if (sub === '/media/upload') {
        if (!isPost) return methodNotAllowed();
        const admin = await requirePerm(['store.manage', 'notifications.send', 'badges.manage']);
        if (!admin) return true;
        const rawB64 = body.base64 || body.imageBase64
          || (typeof body.data === 'string' ? body.data : (isPlainObject(body.data) ? body.data.base64 : null));
        if (typeof rawB64 !== 'string' || !rawB64.trim()) return badRequest('invalid_image');
        const comma = rawB64.indexOf(',');
        const b64 = (rawB64.startsWith('data:') && comma >= 0 ? rawB64.slice(comma + 1) : rawB64).replace(/\s+/g, '');
        let buf;
        try { buf = Buffer.from(b64, 'base64'); } catch (_) { return badRequest('invalid_image'); }
        if (!buf || buf.length < 16) return badRequest('invalid_image');
        if (buf.length > MAX_IMAGE_BYTES) return badRequest('image_too_large');

        let ext = null;
        let mime = null;
        if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
          ext = 'jpg'; mime = 'image/jpeg';
        } else if (
          buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
          buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a
        ) {
          ext = 'png'; mime = 'image/png';
        } else if (
          buf.length >= 12 &&
          buf.toString('ascii', 0, 4) === 'RIFF' &&
          buf.toString('ascii', 8, 12) === 'WEBP'
        ) {
          ext = 'webp'; mime = 'image/webp';
        } else {
          return badRequest('invalid_image');
        }

        const st = typeof supabaseApi.serviceToken === 'function' ? supabaseApi.serviceToken() : null;
        if (!st) {
          sendJson(res, 503, { ok: false, error: 'service_auth_not_configured' });
          return true;
        }
        const baseUrl = supabaseApi.SUPABASE_URL || env.SUPABASE_URL || 'https://ftybkpynirvitzwtmmbt.supabase.co';
        const apiKey = supabaseApi.SUPABASE_KEY || env.SUPABASE_ANON_KEY || st;
        const objectPath = `${admin.userId.slice(0, 8)}/${nowFn()}-${crypto.randomUUID()}.${ext}`;
        let upRes;
        try {
          upRes = await fetchImpl(`${baseUrl}/storage/v1/object/${STORAGE_BUCKET}/${objectPath}`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${st}`,
              apikey: apiKey,
              'Content-Type': mime,
              'x-upsert': 'true',
            },
            body: buf,
          });
        } catch (err) {
          logger('storage upload exception', err && err.message);
          sendJson(res, 502, { ok: false, error: 'storage_upload_failed' });
          return true;
        }
        if (!upRes || !upRes.ok) {
          logger('storage upload failed status', upRes && upRes.status);
          sendJson(res, 502, { ok: false, error: 'storage_upload_failed' });
          return true;
        }
        const publicUrl = `${baseUrl}/storage/v1/object/public/${STORAGE_BUCKET}/${objectPath}`;
        const data = { url: publicUrl, path: objectPath, size: buf.length };
        sendJson(res, 200, { ok: true, url: publicUrl, path: objectPath, size: buf.length, contentType: mime, data });
        return true;
      }

      return notFound();
    } catch (err) {
      logger('admin platform route error', sub, err && err.message);
      if (!res.writableEnded && !res.destroyed) {
        sendJson(res, 500, { ok: false, error: 'internal_error' });
      }
      return true;
    }
  }

  return {
    handleHttp,
    isFeatureEnabled,
    isMaintenanceMode,
    recordBridgeUser,
    runCampaign,
    start,
    stop,
    refreshSettings,
    authorizer,
    constants: {
      ROLES: ROLES.slice(),
      ALL_PERMISSIONS: ALL_PERMISSIONS.slice(),
      ROLE_PERMISSIONS,
      BAN_REASON_PRESETS: BAN_REASON_PRESETS.slice(),
      BAN_TYPES: BAN_TYPES.slice(),
      DURATION_PRESETS,
    },
  };
}

module.exports = {
  createAdminPlatformService,
  mapAdminPermissionForRoute,
  mapRpcError,
  cleanRpcData,
  parseBadgeStatusFilter,
};
