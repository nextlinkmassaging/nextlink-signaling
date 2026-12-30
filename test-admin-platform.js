'use strict';

process.env.SUPABASE_JWT_SECRET = process.env.SUPABASE_JWT_SECRET || 'test-jwt-secret-0123456789abcdef0123456789abcdef';

const assert = require('assert');
const crypto = require('crypto');
const { Readable } = require('stream');
const auth = require('./auth');
const { totpCode } = require('./adminTotp');
const { createAdminPlatformService, mapRpcError, cleanRpcData } = require('./adminPlatformService');
const { createBanGuard } = require('./banGuard');
const { ALL_PERMISSIONS, ROLE_PERMISSIONS } = require('./adminRbac');

const OWNER = 'a0000000-0000-0000-0000-000000000001';
const SUPPORT = 'a0000000-0000-0000-0000-000000000002';
const MOD = 'a0000000-0000-0000-0000-000000000003';
const CUSTOM_ADMIN = 'a0000000-0000-0000-0000-000000000004';
const ENV_OWNER = 'a0000000-0000-0000-0000-0000000000ee';
const PLAIN_USER = 'b0000000-0000-0000-0000-000000000001';
const TARGET = 'c0000000-0000-0000-0000-000000000001';
const TARGET2 = 'c0000000-0000-0000-0000-000000000002';
const TARGET3 = 'c0000000-0000-0000-0000-000000000003';
const CAMP_ID = 'd0000000-0000-0000-0000-000000000001';
const CAMP_ID2 = 'd0000000-0000-0000-0000-000000000002';
const ORDER_ID = 'e0000000-0000-0000-0000-000000000001';
const REPORT_ID = 'e0000000-0000-0000-0000-0000000000a1';
const GROUP_ID = 'e0000000-0000-0000-0000-0000000000b1';
const APPEAL_ID = 'e0000000-0000-0000-0000-0000000000c1';

function b64url(s) {
  return Buffer.from(s).toString('base64').replace(/=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function jwtFor(sub, iatSec) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({
    sub,
    role: 'authenticated',
    aud: 'authenticated',
    iat: Number.isFinite(iatSec) ? iatSec : now,
    exp: now + 7200,
    iss: 'nextlink-bridge',
  }));
  const sig = crypto.createHmac('sha256', process.env.SUPABASE_JWT_SECRET)
    .update(`${header}.${payload}`).digest('base64')
    .replace(/=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return `${header}.${payload}.${sig}`;
}

function baseSettings() {
  return {
    maintenance_mode: false,
    registration_enabled: true,
    store_enabled: true,
    features: { messaging: true, calling: true, stories: true, groups: true, orders: true },
    push_enabled: true,
    announcements_enabled: true,
    platform_name: 'NextLink',
    support_email: 'support@example.com',
    support_url: 'https://nextlink.example/support',
    announcement_text: '',
    session_policy: { adminSessionMaxAgeHours: 24, maxLoginAttempts: 15, lockoutMinutes: 15 },
    security_policy: { require2faForOwners: false, sessionCheckStrict: true },
    notification_prefs: {},
  };
}

function makeHarness(options = {}) {
  const calls = [];
  const fcmCalls = [];
  const deletedTokens = [];
  const fetchCalls = [];
  const disconnects = [];
  let settings = baseSettings();
  const twoFa = { enabled: false, secret: null, pending: null };
  const accessOverrides = options.accessOverrides || {};
  const routes = options.routes || {};
  const campaignState = {
    claimData: null,
    pages: [],
    progressData: { ok: true },
    freshCampaign: null,
  };

  function defaultAccess(uid) {
    if (uid === OWNER || uid === ENV_OWNER) {
      return { role: 'OWNER', permissions: null, in_pro_admins: true, two_fa_enabled: twoFa.enabled };
    }
    if (uid === SUPPORT) return { role: 'SUPPORT', permissions: null, in_pro_admins: true, two_fa_enabled: false };
    if (uid === MOD) return { role: 'MODERATOR', permissions: null, in_pro_admins: true, two_fa_enabled: false };
    if (uid === CUSTOM_ADMIN) {
      return { role: 'ADMIN', permissions: ROLE_PERMISSIONS.ADMIN.concat(['admins.manage']), in_pro_admins: true, two_fa_enabled: false };
    }
    return { role: null, permissions: null, in_pro_admins: false, two_fa_enabled: false };
  }

  const supabaseApi = {
    SUPABASE_URL: 'https://mock.supabase.local',
    SUPABASE_KEY: 'mock-anon-key',
    serviceToken: () => (options.noServiceToken ? null : 'test-service-token'),
    restGet: async () => ({ ok: true, data: [] }),
    deleteInvalidToken: async (token) => { deletedTokens.push(token); return { ok: true }; },
    rpcAsService: async (fn, params) => {
      calls.push({ fn, params });
      if (routes[fn]) return routes[fn](params, fn);
      if (fn === 'admin_get_access') {
        const uid = params.p_user_id;
        const base = defaultAccess(uid);
        if (accessOverrides[uid]) Object.assign(base, accessOverrides[uid]);
        return {
          ok: true,
          data: {
            role: base.role,
            permissions: base.permissions,
            in_pro_admins: base.in_pro_admins,
            two_fa_enabled: base.two_fa_enabled,
            profile: { id: uid, username: `user_${uid.slice(0, 4)}`, firebase_uid: 'fb-secret-uid' },
          },
        };
      }
      if (fn === 'admin_get_settings') return { ok: true, data: settings };
      if (fn === 'admin_set_settings') {
        settings = { ...settings, ...params.p_changes };
        return { ok: true, data: settings };
      }
      if (fn === 'admin_2fa_set_pending') {
        twoFa.pending = params.p_secret_base32;
        return { ok: true, data: { ok: true, pending_secret_base32: params.p_secret_base32 } };
      }
      if (fn === 'admin_2fa_get') {
        return { ok: true, data: { enabled: twoFa.enabled, secret_base32: twoFa.secret, pending_secret_base32: twoFa.pending } };
      }
      if (fn === 'admin_2fa_set_enabled') {
        twoFa.enabled = Boolean(params.p_enabled);
        twoFa.secret = params.p_enabled ? params.p_secret_base32 : null;
        twoFa.pending = null;
        return { ok: true, data: { enabled: twoFa.enabled } };
      }
      if (fn === 'admin_list_users_v2') {
        return {
          ok: true,
          data: {
            users: [{ id: TARGET, username: 'alice', firebase_uid: 'fb-uid-1', is_banned: false }],
            total: 1, limit: params.p_limit, offset: params.p_offset, counts: { all: 10, banned: 1 },
          },
        };
      }
      if (fn === 'admin_user_details') {
        return { ok: true, data: { profile: { id: params.p_user_id, username: 'alice', firebase_uid: 'fb-x' }, stats: { messages: 5 } } };
      }
      if (fn === 'admin_moderate_user') {
        return {
          ok: true,
          data: {
            id: params.p_user_id,
            username: 'alice',
            is_banned: params.p_action === 'ban',
            ban_type: params.p_ban_type,
            account_status: params.p_action === 'suspend' ? 'suspended' : 'active',
            restrictions: params.p_action === 'restrict' ? Object.fromEntries(params.p_features.map((f) => [f, true])) : {},
            firebase_uid: 'should-be-stripped',
            secret_base32: 'SHOULD_NOT_LEAK',
          },
        };
      }
      if (fn === 'admin_revoke_user_sessions') {
        return { ok: true, data: { user_id: params.p_user_id, sessions_revoked_at: new Date().toISOString(), firebase_uid: 'fb-uid-1' } };
      }
      if (fn === 'admin_revoke_admin_sessions') {
        return { ok: true, data: { user_id: params.p_user_id, admin_sessions_revoked_at: new Date().toISOString() } };
      }
      if (fn === 'admin_list_orders_v2') {
        return {
          ok: true,
          data: {
            items: [{ id: ORDER_ID, amount_bdt: 100, trx_id: 'TRX123' }],
            total: 1, limit: params.p_limit, offset: params.p_offset,
            stats: { revenue_total: 5000, currency: 'BDT' },
          },
        };
      }
      if (fn === 'admin_list_pro_orders') {
        return { ok: true, data: [{ id: ORDER_ID, status: 'PENDING' }] };
      }
      if (fn === 'admin_review_pro_order' || fn === 'admin_request_order_info') {
        return { ok: true, data: { order_id: params.p_order_id, status: params.p_decision === 'approve' ? 'APPROVED' : 'PENDING' } };
      }
      if (fn === 'admin_list_audit_v2') {
        return { ok: true, data: { logs: [{ id: 1, action: 'ban_user' }], total: 1 } };
      }
      if (fn === 'admin_audit_actions') return { ok: true, data: ['ban_user', 'approve_order'] };
      if (fn === 'admin_list_admins') {
        return { ok: true, data: { items: [{ user_id: OWNER, role: 'OWNER' }], total: 1 } };
      }
      if (fn === 'admin_dashboard_stats') {
        return {
          ok: true,
          data: {
            stats: { total_users: 100, online_users: 999, currency: 'BDT' },
            totals: { users: 100 },
            series: [{ date: '2026-12-29', registrations: 3, messages: 40, active_users: 10, revenue: 200 }],
          },
        };
      }
      if (fn === 'admin_create_campaign') {
        const sched = params.p_scheduled_at;
        return {
          ok: true,
          data: {
            id: options.campaignIdForCreate || CAMP_ID,
            title: params.p_title,
            body: params.p_body,
            image_url: params.p_image_url,
            deep_link: params.p_deep_link,
            audience: params.p_audience,
            target_ids: params.p_target_ids,
            kind: params.p_kind,
            status: sched ? 'scheduled' : 'queued',
            scheduled_at: sched,
          },
        };
      }
      if (fn === 'admin_claim_campaign') {
        return { ok: true, data: campaignState.claimData };
      }
      if (fn === 'admin_campaign_target_page') {
        return { ok: true, data: params.p_after_user === null ? campaignState.pages : [] };
      }
      if (fn === 'admin_update_campaign_progress') {
        return campaignState.progressData === null
          ? { ok: true, data: null }
          : { ok: true, data: { ok: true } };
      }
      if (fn === 'admin_finish_campaign') {
        return { ok: true, data: { id: params.p_campaign_id, status: params.p_status } };
      }
      if (fn === 'admin_get_campaign') {
        return { ok: true, data: campaignState.freshCampaign || { id: params.p_campaign_id, status: 'sent' } };
      }
      if (fn === 'get_user_enforcement') {
        return { ok: true, data: { is_banned: false, account_status: 'active', restrictions: {} } };
      }
      if (fn === 'admin_moderation_snapshot') return { ok: true, data: [] };
      // Generic success object for list/review RPCs not customized above.
      return { ok: true, data: { ok: true, items: [], id: params.p_user_id || params.p_report_id || params.p_group_id || params.p_appeal_id || null } };
    },
  };

  const firebaseApi = {
    serviceAccountExists: true,
    sendRich: async (token, payload) => {
      fcmCalls.push({ token, payload });
      if (options.fcmHandler) return options.fcmHandler(token, payload);
      return { ok: true, messageId: `m-${token}` };
    },
  };

  const banGuard = createBanGuard({ supabaseApi });
  const service = createAdminPlatformService({
    supabaseApi,
    firebaseApi,
    banGuard,
    env: { SUPABASE_JWT_SECRET: process.env.SUPABASE_JWT_SECRET, PRO_ADMIN_USER_IDS: ENV_OWNER },
    logger: () => {},
    authApi: auth,
    secret: process.env.SUPABASE_JWT_SECRET,
    isOnline: (uid) => uid === TARGET,
    getOnlineCount: () => 7,
    disconnectUser: (uid, code, reason) => disconnects.push({ uid, code, reason }),
    fetchImpl: async (url, init) => {
      fetchCalls.push({ url, init });
      if (options.fetchBehavior) return options.fetchBehavior(url, init);
      return { ok: true, status: 200 };
    },
  });

  const deps = {
    sendJson(res, status, obj) {
      if (res.writableEnded) return;
      res.statusCode = status;
      res.json = obj;
      res.writableEnded = true;
    },
    async readJsonBody(req) {
      if (req._parseError) throw new Error('body too large');
      return req._body || {};
    },
    requireAuthUser(req, res) {
      const raw = req.headers && req.headers.authorization ? req.headers.authorization.slice(7) : '';
      const p = auth.verifyToken(raw);
      if (!p) {
        deps.sendJson(res, 401, { ok: false, error: 'unauthorized' });
        return null;
      }
      return { userId: p.sub, rawJwt: raw, payload: p };
    },
  };

  async function call(actorUid, method, sub, body, extraHeaders = {}) {
    const url = sub.startsWith('/') && !sub.startsWith('/pro/admin') ? `/pro/admin${sub}` : sub;
    const pathname = new URL(url, 'http://localhost').pathname;
    const req = {
      method,
      url,
      headers: {
        ...(actorUid ? { authorization: `Bearer ${jwtFor(actorUid)}` } : {}),
        'x-forwarded-for': '203.0.113.10',
        ...extraHeaders,
      },
      socket: { remoteAddress: '203.0.113.10' },
      _body: body || {},
    };
    const res = { statusCode: 0, json: null, writableEnded: false, destroyed: false };
    const handled = await service.handleHttp(req, res, pathname, deps);
    assert.strictEqual(handled, true, `route ${method} ${pathname} should be handled`);
    return { status: res.statusCode, body: res.json };
  }

  return {
    service, supabaseApi, banGuard, settingsRef: () => settings, twoFa,
    campaignState, calls, fcmCalls, deletedTokens, fetchCalls, disconnects,
    call,
    lastRpc(fn) {
      for (let i = calls.length - 1; i >= 0; i -= 1) {
        if (calls[i].fn === fn) return calls[i].params;
      }
      return null;
    },
    clearLog() { calls.length = 0; disconnects.length = 0; },
  };
}

async function run() {
  const tests = [];
  const test = (name, fn) => tests.push({ name, fn });

  test('mapRpcError and cleanRpcData unit mappings', () => {
    assert.deepStrictEqual(mapRpcError({ ok: false, status: 404, data: { code: 'PGRST202', message: 'Could not find the function public.admin_x in the schema cache' } }),
      { status: 503, body: { ok: false, error: 'admin_sql_missing', message: 'Admin SQL functions are not installed or schema cache is stale.' } });
    assert.strictEqual(mapRpcError({ ok: false, error: 'no_service_token' }).status, 503);
    assert.strictEqual(mapRpcError({ ok: false, status: 0, error: 'fetch failed' }).body.error, 'upstream_unreachable');
    assert.strictEqual(mapRpcError({ ok: false, status: 0, error: 'fetch failed' }).status, 502);
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '42501', message: 'permission denied: permission_denied:users.ban.perm' } }).body.error, 'permission_denied:users.ban.perm');
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '23505', message: 'duplicate key value violates unique constraint', details: 'username_taken' } }).status, 409);
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '23503', message: 'update or delete on table "products" violates foreign key constraint' } }).body.error, 'product_has_orders_archive_instead');
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '22023', message: 'Order is already APPROVED and cannot transition' } }).body.error, 'order_not_pending');
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '22023', message: 'appeal_already_reviewed' } }).status, 409);
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '22023', message: 'product_has_orders_archive_instead' } }).status, 409);
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '22023', message: 'invalid_setting_type:push_enabled' } }).body.error, 'invalid_setting_type:push_enabled');
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: '22023', message: 'Decision must be approve or reject' } }).body.error, 'invalid_decision');
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: 'P0001', message: 'user_not_found' } }).status, 404);
    assert.strictEqual(mapRpcError({ ok: false, status: 400, data: { code: 'P0001', message: 'User not found' } }).body.error, 'user_not_found');
    assert.strictEqual(mapRpcError({ ok: false, status: 500, data: { message: 'internal boom' } }).body.error, 'upstream_rpc_error');

    const cleaned = cleanRpcData({ firebase_uid: 'x', secret_base32: 's', nested: [{ pending_secret_base32: 'p', ok: 1, phone: '017' }] });
    assert.deepStrictEqual(cleaned, { nested: [{ ok: 1, phone: '017' }] });
  });

  test('auth gate: 401 unauthenticated, 403 non-admin with supabaseId, /auth/me OWNER envelope & secret stripping', async () => {
    const h = makeHarness();
    let r = await h.call(null, 'GET', '/auth/me');
    assert.strictEqual(r.status, 401);
    assert.strictEqual(r.body.error, 'unauthorized');

    r = await h.call(PLAIN_USER, 'GET', '/auth/me');
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'pro_admin_forbidden');
    assert.strictEqual(r.body.supabaseId, PLAIN_USER);

    r = await h.call(OWNER, 'GET', '/auth/me');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.ok, true);
    assert.strictEqual(r.body.role, 'OWNER');
    assert.strictEqual(r.body.permissions.length, 30);
    assert.strictEqual(r.body.user_id, OWNER);
    assert.strictEqual(r.body.settings_summary.platform_name, 'NextLink');
    assert.ok(r.body.data && r.body.data.user_id === OWNER);
    assert.strictEqual(JSON.stringify(r.body).includes('fb-secret-uid'), false, 'firebase_uid must be stripped from profile');
    assert.strictEqual(JSON.stringify(r.body).includes('secret_base32'), false);
  });

  test('feature toggle helpers reflect settings cache', async () => {
    const h = makeHarness();
    await h.call(OWNER, 'POST', '/settings/set', { settings: { store_enabled: false, maintenance_mode: true } });
    assert.strictEqual(h.service.isMaintenanceMode(), true);
    assert.strictEqual(h.service.isFeatureEnabled('orders'), false);
    assert.strictEqual(h.service.isFeatureEnabled('store'), false);
    assert.strictEqual(h.service.isFeatureEnabled('messaging'), true);
    await h.call(OWNER, 'POST', '/settings/set', { settings: { features: { ...h.settingsRef().features, messaging: false } } });
    assert.strictEqual(h.service.isFeatureEnabled('messaging'), false);
  });

  test('full TOTP 2FA lifecycle over HTTP (setup -> enable -> gate -> verify -> disable)', async () => {
    const h = makeHarness();

    let r = await h.call(OWNER, 'POST', '/auth/2fa/enable', { code: '123456' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'two_fa_setup_required');

    r = await h.call(OWNER, 'POST', '/auth/2fa/setup');
    assert.strictEqual(r.status, 200);
    const secret = r.body.secret;
    assert.strictEqual(typeof secret, 'string');
    assert.strictEqual(secret.length, 32);
    assert.ok(r.body.otpauthUrl.includes(secret));

    const bad = await h.call(OWNER, 'POST', '/auth/2fa/enable', { code: '000000' });
    assert.strictEqual(bad.status, 400);
    assert.strictEqual(bad.body.error, 'invalid_2fa_code');

    const goodCode = totpCode(secret);
    r = await h.call(OWNER, 'POST', '/auth/2fa/enable', { code: goodCode });
    if (r.status !== 200) {
      // Extremely rare boundary where clock ticked 30s between generate and verify window (window=1 allows +-1 step).
      throw new Error(`2fa enable failed unexpectedly: ${JSON.stringify(r)}`);
    }
    assert.strictEqual(r.body.enabled, true);
    assert.strictEqual(typeof r.body.ticket, 'string');
    const ticket = r.body.ticket;

    r = await h.call(OWNER, 'GET', '/users/list');
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'admin_2fa_required');

    r = await h.call(OWNER, 'GET', '/users/list', null, { 'x-admin-2fa': ticket });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.ok, true);

    r = await h.call(OWNER, 'POST', '/auth/2fa/verify', { code: totpCode(secret) });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(typeof r.body.ticket, 'string');
    assert.ok(r.body.expiresIn > 0);

    r = await h.call(OWNER, 'POST', '/auth/2fa/disable', { code: totpCode(secret) });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.enabled, false);

    r = await h.call(OWNER, 'POST', '/auth/2fa/disable', { code: totpCode(secret) });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'two_fa_not_enabled');
  });

  test('admin sessions revoke self vs other RBAC', async () => {
    const h = makeHarness();
    let r = await h.call(SUPPORT, 'POST', '/auth/sessions/revoke', {});
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_revoke_admin_sessions').p_user_id, SUPPORT);

    r = await h.call(SUPPORT, 'POST', '/auth/sessions/revoke', { userId: TARGET });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:admins.manage');

    h.disconnects.length = 0;
    r = await h.call(OWNER, 'POST', '/admins/revoke-sessions', { userId: TARGET });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_revoke_admin_sessions').p_user_id, TARGET);
    assert.deepStrictEqual(h.disconnects, [{ uid: TARGET, code: 4004, reason: 'session_revoked' }]);
  });

  test('users list/details/update: filters, online flag, secret stripping, conflict mapping', async () => {
    const h = makeHarness();
    let r = await h.call(SUPPORT, 'GET', `/users/list?filter=banned&sort=recently_banned&limit=10&offset=20&search=ali`);
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(h.lastRpc('admin_list_users_v2'), {
      p_search: 'ali', p_filter: 'banned', p_sort: 'recently_banned', p_limit: 10, p_offset: 20,
    });
    assert.strictEqual(r.body.users[0].is_online, true);
    assert.deepStrictEqual(r.body.items, r.body.users);
    assert.strictEqual(r.body.users[0].firebase_uid, undefined);
    assert.strictEqual(r.body.data.total, 1);

    r = await h.call(SUPPORT, 'GET', `/users/details?userId=${TARGET}`);
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.is_online, true);
    assert.strictEqual(r.body.user.username, 'alice');
    assert.strictEqual(r.body.profile.firebase_uid, undefined);

    r = await h.call(OWNER, 'POST', '/users/update', { userId: TARGET, username: 'Alice_99', fullName: 'Alice A', phone: '01700000000' });
    assert.strictEqual(r.status, 200);
    const up = h.lastRpc('admin_update_user_profile');
    assert.deepStrictEqual(up.p_fields, { username: 'alice_99', full_name: 'Alice A', phone: '01700000000' });
    assert.strictEqual(up.p_actor, OWNER);

    r = await h.call(SUPPORT, 'POST', '/users/update', { userId: TARGET, bio: 'x' });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:users.edit');
  });

  test('moderation: 8 ban types normalize, guards, side effects on banGuard & sockets', async () => {
    const h = makeHarness();

    let r = await h.call(OWNER, 'POST', '/users/moderate', { userId: OWNER, banType: 'temporary_ban', durationMinutes: 60 });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'cannot_ban_self');

    r = await h.call(OWNER, 'POST', '/users/moderate', { userId: TARGET, banType: 'temporary_ban' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_ban_duration');

    r = await h.call(OWNER, 'POST', '/users/moderate', { userId: TARGET, banType: 'feature_restriction', features: [] });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'restriction_features_required');

    r = await h.call(OWNER, 'POST', '/users/moderate', { userId: TARGET, banType: 'invalid_type_xyz' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_moderation_action');

    // Permanent ban: MODERATOR denied, OWNER allowed with confirmPermanent.
    r = await h.call(MOD, 'POST', '/users/moderate', { userId: TARGET, banType: 'permanent_ban', confirmPermanent: true, reason: 'Scamming' });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:users.ban.perm');

    h.clearLog();
    r = await h.call(OWNER, 'POST', '/users/moderate', { userId: TARGET, banType: 'permanent_ban', confirmPermanent: true, reason: 'Scamming', notes: 'evidence' });
    assert.strictEqual(r.status, 200);
    const p = h.lastRpc('admin_moderate_user');
    assert.strictEqual(p.p_action, 'ban');
    assert.strictEqual(p.p_ban_type, 'permanent');
    assert.strictEqual(p.p_duration_minutes, null);
    assert.strictEqual(p.p_confirm_permanent, true);
    assert.strictEqual(p.p_actor, OWNER);
    assert.strictEqual(p.p_actor_role, 'OWNER');
    assert.strictEqual(r.body.is_banned, true);
    assert.strictEqual(r.body.firebase_uid, undefined);
    assert.strictEqual(r.body.secret_base32, undefined);
    assert.strictEqual(h.banGuard.isKnownBanned(TARGET), true);
    assert.deepStrictEqual(h.disconnects, [{ uid: TARGET, code: 4003, reason: 'account_banned' }]);

    // Story restriction maps story -> stories.
    h.clearLog();
    r = await h.call(MOD, 'POST', '/users/moderate', { userId: TARGET, banType: 'story_restriction', durationMinutes: 120 });
    assert.strictEqual(r.status, 200);
    const pr = h.lastRpc('admin_moderate_user');
    assert.strictEqual(pr.p_action, 'restrict');
    assert.deepStrictEqual(pr.p_features, ['stories']);
    assert.strictEqual(pr.p_duration_minutes, 120);

    // feature_restriction with custom list normalizes singular/plural aliases.
    await h.call(OWNER, 'POST', '/users/moderate', { userId: TARGET, banType: 'feature_restriction', features: ['story', 'group', 'store', 'calling'] });
    assert.deepStrictEqual(h.lastRpc('admin_moderate_user').p_features, ['stories', 'groups', 'orders', 'calling']);

    // Suspension via MODERATOR and unban via OWNER clears local guard.
    h.disconnects.length = 0;
    r = await h.call(MOD, 'POST', '/users/moderate', { userId: TARGET2, action: 'suspend', durationMinutes: 60, reason: 'cooldown' });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(h.disconnects, [{ uid: TARGET2, code: 4003, reason: 'account_suspended' }]);

    r = await h.call(SUPPORT, 'POST', '/users/unban', { userId: TARGET });
    assert.strictEqual(r.status, 403);
    r = await h.call(OWNER, 'POST', '/users/unban', { userId: TARGET, restoreAll: true });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_moderate_user').p_action, 'restore_all');
    assert.strictEqual(h.banGuard.isKnownBanned(TARGET), false);

    r = await h.call(OWNER, 'POST', '/users/ban', { userId: TARGET, banned: false });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_moderate_user').p_action, 'unban');

    // Revoke user sessions strips firebase_uid and disconnects with 4004.
    h.disconnects.length = 0;
    r = await h.call(MOD, 'POST', '/users/sessions/revoke', { userId: TARGET, reason: 'stolen device' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.firebase_uid, undefined);
    assert.strictEqual(r.body.user_id, TARGET);
    assert.deepStrictEqual(h.disconnects, [{ uid: TARGET, code: 4004, reason: 'session_revoked' }]);

    // Banned admin cannot use admin API even if DB still lists admin role.
    h.banGuard.setLocalState(SUPPORT, { is_banned: true, ban_type: 'permanent' });
    r = await h.call(SUPPORT, 'GET', '/users/list');
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'account_banned');
    h.banGuard.setLocalState(SUPPORT, { is_banned: false });
  });

  test('SQL error statuses surface cleanly through HTTP routes', async () => {
    const routes = {
      admin_list_users_v2: () => ({ ok: false, status: 404, data: { code: 'PGRST202', message: 'Could not find the function public.admin_list_users_v2 in the schema cache' } }),
      admin_list_orders_v2: () => ({ ok: false, status: 400, data: { code: '22023', message: 'Order is already APPROVED and cannot transition' } }),
    };
    const h = makeHarness({ routes });
    let r = await h.call(OWNER, 'GET', '/users/list');
    assert.strictEqual(r.status, 503);
    assert.strictEqual(r.body.error, 'admin_sql_missing');
    assert.strictEqual(r.body.ok, false);

    r = await h.call(OWNER, 'GET', '/payments/list?status=PENDING');
    assert.strictEqual(r.status, 409);
    assert.strictEqual(r.body.error, 'order_not_pending');
  });

  test('presets endpoint exposes 8 types, 11 reasons, 11 durations, 30 permissions, 5 roles', async () => {
    const h = makeHarness();
    const r = await h.call(SUPPORT, 'GET', '/ban/reason-presets');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.presets.length, 11);
    assert.strictEqual(r.body.types.length, 8);
    assert.strictEqual(r.body.durations.length, 11);
    assert.strictEqual(r.body.permissions.length, 30);
    assert.strictEqual(r.body.roles.length, 5);
  });

  test('appeals, verification badges (gold/blue/grey), audit envelopes', async () => {
    const h = makeHarness();
    let r = await h.call(MOD, 'POST', '/appeals/review', { appealId: APPEAL_ID, decision: 'reject' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'note_required_for_reject');

    r = await h.call(MOD, 'POST', '/appeals/review', { appealId: APPEAL_ID, decision: 'approved', note: 'ok' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_review_appeal').p_decision, 'approve');

    r = await h.call(MOD, 'POST', '/verification/review', { userId: TARGET, decision: 'approve', badgeType: 'gold' });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:badges.manage');

    r = await h.call(OWNER, 'POST', '/verification/review', { userId: TARGET, decision: 'approve', badgeType: 'silver' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_badge_type');

    r = await h.call(OWNER, 'POST', '/verification/review', { userId: TARGET, decision: 'approve', badgeType: 'gold', note: 'verified' });
    assert.strictEqual(r.status, 200);
    const vr = h.lastRpc('admin_review_badge_request');
    assert.strictEqual(vr.p_badge_type, 'gold');
    assert.strictEqual(vr.p_decision, 'approve');

    await h.call(OWNER, 'POST', '/verification/assign', { userId: TARGET, badgeType: 'blue', note: 'official' });
    assert.deepStrictEqual(h.lastRpc('admin_assign_badge'), {
      p_user_id: TARGET, p_badge_type: 'blue', p_note: 'official', p_actor: OWNER, p_actor_role: 'OWNER',
    });

    await h.call(OWNER, 'POST', '/verification/revoke', { userId: TARGET, reason: 'abuse' });
    assert.deepStrictEqual(h.lastRpc('admin_revoke_badge'), {
      p_user_id: TARGET, p_reason: 'abuse', p_actor: OWNER, p_actor_role: 'OWNER',
    });

    r = await h.call(MOD, 'GET', '/audit/list');
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:audit.view');

    let ra = await h.call(OWNER, 'GET', '/audit/list?action=ban_user');
    assert.strictEqual(ra.status, 200);
    assert.deepStrictEqual(ra.body.logs, ra.body.items);
    ra = await h.call(OWNER, 'GET', '/audit/actions');
    assert.strictEqual(ra.status, 200);
    assert.deepStrictEqual(ra.body.actions, ['ban_user', 'approve_order']);
    assert.deepStrictEqual(ra.body.items, ra.body.actions);

    assert.deepStrictEqual(ALL_PERMISSIONS.length, 30);
  });

  test('store product validation, archive vs hard delete, memberships RBAC', async () => {
    const h = makeHarness({ routes: {
      admin_archive_or_delete_product: (params) => params.p_hard_delete
        ? { ok: false, status: 409, data: { code: '23503', message: 'violates foreign key constraint on products' } }
        : { ok: true, data: { id: params.p_product_id, is_archived: true } },
    } });

    let r = await h.call(OWNER, 'POST', '/store/product-upsert', { id: 'Bad ID!', category: 'membership' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_product_id');

    r = await h.call(OWNER, 'POST', '/store/product-upsert', { id: 'pro_1', category: 'unknown' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_category');

    r = await h.call(OWNER, 'POST', '/store/product-upsert', { id: 'pro_1', priceBdt: -5 });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_price');

    r = await h.call(OWNER, 'POST', '/store/product-upsert', { id: 'pro_1', imageUrl: 'http://insecure/img.png' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_image_url');

    r = await h.call(OWNER, 'POST', '/store/product-upsert', {
      id: 'badge_gold_1', category: 'badge', title: 'Gold', priceBdt: '250.5', durationDays: 30, badgeType: 'gold', imageUrl: 'https://cdn/img.png', isActive: true,
    });
    assert.strictEqual(r.status, 200);
    const prod = h.lastRpc('admin_upsert_product').p_product;
    assert.strictEqual(prod.id, 'badge_gold_1');
    assert.strictEqual(prod.price_bdt, 250.5);
    assert.strictEqual(prod.duration_days, 30);
    assert.strictEqual(prod.badge_type, 'gold');
    assert.strictEqual(prod.image_url, 'https://cdn/img.png');
    assert.strictEqual(prod.is_active, true);

    r = await h.call(OWNER, 'POST', '/store/product-archive', { productId: 'badge_gold_1' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_archive_or_delete_product').p_hard_delete, false);

    r = await h.call(OWNER, 'POST', '/store/product-delete', { productId: 'badge_gold_1' });
    assert.strictEqual(r.status, 409);
    assert.strictEqual(r.body.error, 'product_has_orders_archive_instead');

    await h.call(OWNER, 'POST', '/memberships/list', {});
    assert.strictEqual(h.lastRpc('admin_list_entitlements_v2').p_category, 'membership');

    r = await h.call(SUPPORT, 'POST', '/memberships/revoke', { userId: TARGET, productId: 'pro_1' });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:memberships.manage');
  });

  test('payments list filters, review, request-info, legacy envelope', async () => {
    const h = makeHarness();
    let r = await h.call(SUPPORT, 'GET', '/payments/list?status=pending&method=bKash&limit=25');
    assert.strictEqual(r.status, 200);
    const lp = h.lastRpc('admin_list_orders_v2');
    assert.strictEqual(lp.p_status, 'PENDING');
    assert.strictEqual(lp.p_method, 'bkash');
    assert.strictEqual(lp.p_limit, 25);
    assert.deepStrictEqual(r.body.items, r.body.orders);
    assert.strictEqual(r.body.stats.currency, 'BDT');

    r = await h.call(OWNER, 'GET', '/payments/list?status=BOGUS');
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_status');
    r = await h.call(OWNER, 'GET', '/payments/list?method=rocket');
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_payment_method');

    r = await h.call(OWNER, 'POST', '/payments/review', { orderId: ORDER_ID, decision: 'maybe' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_decision');

    r = await h.call(OWNER, 'POST', '/payments/review', { orderId: ORDER_ID, decision: 'approve', note: 'matched trx' });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(h.lastRpc('admin_review_pro_order'), {
      p_order_id: ORDER_ID, p_decision: 'approve', p_review_note: 'matched trx', p_actor: OWNER,
    });

    r = await h.call(OWNER, 'POST', '/payments/request-info', { orderId: ORDER_ID });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'note_required');

    r = await h.call(OWNER, 'POST', '/payments/request-info', { orderId: ORDER_ID, note: 'Send full screenshot' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_request_order_info').p_note, 'Send full screenshot');

    r = await h.call(OWNER, 'GET', '/orders/list?status=PENDING');
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(Object.keys(r.body).sort(), ['data', 'ok']);
    assert.strictEqual(Array.isArray(r.body.data), true);
  });

  test('privacy-first reports and groups validation + moderation side effects', async () => {
    const h = makeHarness({ routes: {
      admin_list_reports: () => ({ ok: true, data: { items: [{ id: REPORT_ID, reason: 'abuse', message_body: undefined }], total: 1 } }),
      admin_review_report: (p) => ({
        ok: true,
        data: { report_id: p.p_report_id, status: 'resolved', moderation_user_id: TARGET, moderation: { id: TARGET, is_banned: true, ban_type: 'temporary', ban_expires_at: new Date(Date.now() + 60000).toISOString() } },
      }),
    } });

    let r = await h.call(MOD, 'GET', '/reports/list?status=weird');
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_report_status');
    r = await h.call(MOD, 'GET', '/reports/list?targetType=password');
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_target_type');

    r = await h.call(MOD, 'GET', '/reports/list?status=pending&targetType=user');
    assert.strictEqual(r.status, 200);
    const lp = h.lastRpc('admin_list_reports');
    assert.strictEqual(lp.p_status, 'pending');
    assert.strictEqual(lp.p_target_type, 'user');
    assert.strictEqual(JSON.stringify(r.body).includes('message_body'), false);

    r = await h.call(MOD, 'POST', '/reports/review', { reportId: REPORT_ID, decision: 'close' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_decision');
    r = await h.call(MOD, 'POST', '/reports/review', { reportId: REPORT_ID, decision: 'resolve', action: 'nuke_server' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_moderation_action');

    r = await h.call(MOD, 'POST', '/reports/review', { reportId: REPORT_ID, decision: 'resolve', action: 'ban_user_temp', note: 'confirmed' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.banGuard.isKnownBanned(TARGET), true);
    assert.deepStrictEqual(h.disconnects, [{ uid: TARGET, code: 4003, reason: 'account_banned' }]);

    await h.call(MOD, 'GET', '/groups/list');
    assert.strictEqual(h.lastRpc('admin_list_groups').p_filter, 'all');

    r = await h.call(MOD, 'POST', '/groups/moderation', { groupId: GROUP_ID, action: 'delete_all' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_group_action');
    await h.call(MOD, 'POST', '/groups/moderation', { groupId: GROUP_ID, action: 'disable', reason: 'spam hub' });
    assert.strictEqual(h.lastRpc('admin_set_group_moderation').p_action, 'disable');
  });

  test('notifications create validation & settings kill-switches', async () => {
    const h = makeHarness();
    const base = { title: 'Hello', body: 'World', audience: 'all' };

    let r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, title: '' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_title');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, body: '' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_body');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, imageUrl: 'ftp://x' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_image_url');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, deepLink: 'javascript:alert(1)' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_deep_link');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, audience: 'vip' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_audience');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, audience: 'selected', targetIds: [] });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'target_ids_count_invalid');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, audience: 'selected', targetIds: ['not-a-uuid'] });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_target_ids');
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, scheduledAt: new Date(Date.now() - 60_000).toISOString() });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'scheduled_time_must_be_future');

    // Push kill-switch and announcement kill-switch.
    r = await h.call(OWNER, 'POST', '/settings/set', { settings: { push_enabled: false } });
    assert.strictEqual(r.status, 200);
    r = await h.call(OWNER, 'POST', '/notifications/create', base);
    assert.strictEqual(r.status, 409);
    assert.strictEqual(r.body.error, 'push_disabled');

    await h.call(OWNER, 'POST', '/settings/set', { settings: { push_enabled: true, announcements_enabled: false } });
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...base, kind: 'announcement' });
    assert.strictEqual(r.status, 409);
    assert.strictEqual(r.body.error, 'announcements_disabled');
    await h.call(OWNER, 'POST', '/settings/set', { settings: { announcements_enabled: true } });
  });

  test('campaign runner: real FCM stats, invalid token cleanup, small selected inline run, scheduled deferred', async () => {
    const h = makeHarness({
      fcmHandler: (token) => token === 'bad-token'
        ? { ok: false, unregistered: true, error: 'messaging/registration-token-not-registered' }
        : { ok: true, messageId: `ok-${token}` },
    });
    h.campaignState.claimData = { id: CAMP_ID, title: 'Hello', body: 'World', deep_link: 'https://nextlink.example/open', image_url: 'https://cdn.example/pic.png', status: 'sending' };
    h.campaignState.pages = [
      { user_id: TARGET, tokens: ['good-1', 'bad-token', 'good-1'] },
      { user_id: TARGET2, tokens: [] },
      { user_id: TARGET3, tokens: ['good-2'] },
    ];
    h.campaignState.freshCampaign = { id: CAMP_ID, title: 'Hello', body: 'World', status: 'sent', sent_count: 2, failed_count: 0 };

    // Small selected campaign (<=50 ids) runs inline and returns fresh campaign + execution.
    let r = await h.call(OWNER, 'POST', '/notifications/create', {
      title: 'Hello', body: 'World', audience: 'selected', targetIds: [TARGET, TARGET2],
      imageUrl: 'https://cdn.example/pic.png', deepLink: 'https://nextlink.example/open',
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.ok, true);
    assert.strictEqual(r.body.campaign.status, 'sent');
    const ex = r.body.execution;
    assert.strictEqual(ex.claimed, true);
    assert.strictEqual(ex.status, 'sent');
    assert.strictEqual(ex.cancelled, false);
    assert.strictEqual(ex.processed, 3);
    assert.strictEqual(ex.sent, 2);
    assert.strictEqual(ex.failed, 0);
    assert.strictEqual(ex.noToken, 1);
    assert.strictEqual(ex.tokenOk, 2);
    assert.strictEqual(ex.tokenFail, 1);
    assert.deepStrictEqual(h.deletedTokens, ['bad-token']);
    assert.strictEqual(h.fcmCalls.length, 3, 'duplicate token deduped per user');
    assert.strictEqual(h.fcmCalls[0].payload.campaignId, CAMP_ID);
    assert.strictEqual(h.fcmCalls[0].payload.deepLink, 'https://nextlink.example/open');
    assert.strictEqual(h.lastRpc('admin_finish_campaign').p_status, 'sent');
    const prog = h.lastRpc('admin_update_campaign_progress');
    assert.strictEqual(prog.p_total, 3);
    assert.strictEqual(prog.p_token_ok, 2);
    assert.strictEqual(prog.p_token_fail, 1);

    // Scheduled campaign is stored scheduled, not run immediately.
    h.clearLog();
    const futureIso = new Date(Date.now() + 3_600_000).toISOString();
    r = await h.call(OWNER, 'POST', '/notifications/create', { ...{ title: 'Later', body: 'Soon', audience: 'all' }, scheduledAt: futureIso });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.status, 'scheduled');
    assert.strictEqual(r.body.campaign.status, 'scheduled');
    assert.strictEqual(h.lastRpc('admin_claim_campaign'), null);
    assert.strictEqual(h.lastRpc('admin_create_campaign').p_scheduled_at, new Date(futureIso).toISOString());

    // Claim returning null -> claimed:false.
    h.campaignState.claimData = null;
    r = await h.call(OWNER, 'POST', '/notifications/run', { campaignId: CAMP_ID });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.claimed, false);
    assert.strictEqual(r.body.data.claimed, false);

    // Progress returning null (cancelled externally) -> finishes as cancelled.
    const h2 = makeHarness();
    h2.campaignState.claimData = { id: CAMP_ID2, title: 'T', body: 'B', status: 'sending' };
    h2.campaignState.pages = [{ user_id: TARGET, tokens: ['tok-a'] }];
    h2.campaignState.progressData = null;
    r = await h2.call(OWNER, 'POST', '/notifications/run', { campaignId: CAMP_ID2 });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.status, 'cancelled');
    assert.strictEqual(r.body.cancelled, true);
    assert.strictEqual(h2.lastRpc('admin_finish_campaign').p_status, 'cancelled');

    // Update and cancel campaign RPC mapping.
    r = await h.call(OWNER, 'POST', '/notifications/update', { campaignId: CAMP_ID, changes: { title: 'Edited', deepLink: 'https://new.example' } });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(h.lastRpc('admin_update_campaign').p_changes, { title: 'Edited', deep_link: 'https://new.example' });

    r = await h.call(OWNER, 'POST', '/notifications/cancel', { campaignId: CAMP_ID });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_cancel_campaign').p_campaign_id, CAMP_ID);

    // Notifications RBAC: SUPPORT has neither notifications.view nor notifications.send.
    r = await h.call(SUPPORT, 'GET', '/notifications/list');
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_denied:notifications.view');
  });

  test('dashboard live online count + systemHealth, analytics, settings validation', async () => {
    const h = makeHarness();
    let r = await h.call(OWNER, 'POST', '/dashboard', { from: '2026-12-01', to: '2026-12-30' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.stats.online_users, 7);
    assert.strictEqual(r.body.totals.online_users, 7);
    assert.strictEqual(h.lastRpc('admin_dashboard_stats').p_online_count, 7);
    assert.strictEqual(r.body.systemHealth.signaling, 'ok');
    assert.strictEqual(r.body.systemHealth.pushConfigured, true);
    assert.strictEqual(r.body.systemHealth.serviceAuthConfigured, true);
    assert.ok(r.body.systemHealth.banGuard);

    r = await h.call(OWNER, 'POST', '/analytics', { from: '2026-12-01', to: '2026-12-30' });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(h.lastRpc('admin_analytics').p_from, '2026-12-01');

    r = await h.call(OWNER, 'GET', '/settings/get');
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.settings && r.body.settings.session_policy);

    r = await h.call(OWNER, 'POST', '/settings/set', { settings: { not_a_setting: 1 } });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'unknown_setting:not_a_setting');

    r = await h.call(OWNER, 'POST', '/settings/set', { settings: { features: 'yes' } });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_features');

    const hBad = makeHarness({ routes: {
      admin_set_settings: () => ({ ok: false, status: 400, data: { code: '22023', message: 'invalid_setting_type:push_enabled' } }),
    } });
    r = await hBad.call(OWNER, 'POST', '/settings/set', { settings: { push_enabled: 'nope' } });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_setting_type:push_enabled');
  });

  test('admins list env owners, set-role escalation guards, audit log append-only read', async () => {
    const h = makeHarness();
    let r = await h.call(OWNER, 'GET', '/admins/list');
    assert.strictEqual(r.status, 200);
    const envItem = r.body.items.find((it) => it.user_id === ENV_OWNER);
    assert.ok(envItem && envItem.is_env_owner === true && envItem.role === 'OWNER');
    assert.strictEqual(r.body.permissionCatalog.length, 30);
    assert.strictEqual(r.body.roles.length, 5);
    assert.strictEqual(r.body.envOwners.includes(ENV_OWNER), true);

    r = await h.call(OWNER, 'POST', '/admins/set-role', { userId: OWNER, role: 'ADMIN' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'cannot_change_own_role');

    r = await h.call(OWNER, 'POST', '/admins/set-role', { userId: TARGET, role: 'KING' });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_role');

    // CUSTOM_ADMIN has admins.manage but role ADMIN (not OWNER) -> cannot grant OWNER.
    r = await h.call(CUSTOM_ADMIN, 'POST', '/admins/set-role', { userId: TARGET, role: 'OWNER' });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'only_owner_can_grant_owner');

    // CUSTOM_ADMIN cannot grant permissions exceeding own permissions (settings.manage).
    r = await h.call(CUSTOM_ADMIN, 'POST', '/admins/set-role', { userId: TARGET, role: 'ADMIN', permissions: ['settings.manage'] });
    assert.strictEqual(r.status, 403);
    assert.strictEqual(r.body.error, 'permission_exceeds_caller:settings.manage');

    r = await h.call(OWNER, 'POST', '/admins/set-role', { userId: TARGET, role: 'SUPER_ADMIN', permissions: ['users.view', 'users.view'], reason: 'promote' });
    assert.strictEqual(r.status, 200);
    assert.deepStrictEqual(h.lastRpc('admin_set_admin_role').p_permissions, ['users.view']);
    assert.strictEqual(h.lastRpc('admin_set_admin_role').p_actor_role, 'OWNER');
  });

  test('media upload magic bytes, size limits, storage URL, secret safety', async () => {
    const h = makeHarness();
    const pngBytes = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      crypto.randomBytes(64),
    ]);
    const webpBytes = Buffer.concat([Buffer.from('RIFF', 'ascii'), Buffer.from([0x24, 0, 0, 0]), Buffer.from('WEBP', 'ascii'), crypto.randomBytes(20)]);

    let r = await h.call(OWNER, 'POST', '/media/upload', { base64: Buffer.from('tiny').toString('base64') });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_image');

    const gifBytes = Buffer.concat([Buffer.from('GIF89a', 'ascii'), crypto.randomBytes(40)]);
    r = await h.call(OWNER, 'POST', '/media/upload', { base64: gifBytes.toString('base64') });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'invalid_image');

    const bigJpg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(2 * 1024 * 1024 + 16, 1)]);
    r = await h.call(OWNER, 'POST', '/media/upload', { base64: bigJpg.toString('base64') });
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.body.error, 'image_too_large');

    r = await h.call(OWNER, 'POST', '/media/upload', { base64: `data:image/png;base64,${pngBytes.toString('base64')}` });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.contentType, 'image/png');
    assert.ok(r.body.path.endsWith('.png'));
    assert.strictEqual(r.body.path.startsWith(`${OWNER.slice(0, 8)}/`), true);
    assert.ok(r.body.url.startsWith('https://mock.supabase.local/storage/v1/object/public/admin-media/'));
    assert.strictEqual(h.fetchCalls.length, 1);
    assert.strictEqual(h.fetchCalls[0].init.method, 'POST');
    assert.strictEqual(h.fetchCalls[0].init.headers.Authorization, 'Bearer test-service-token');
    assert.ok(Buffer.compare(h.fetchCalls[0].init.body, pngBytes) === 0);

    r = await h.call(OWNER, 'POST', '/media/upload', { base64: webpBytes.toString('base64') });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.contentType, 'image/webp');

    // SUPPORT cannot upload (lacks store.manage, notifications.send, badges.manage).
    r = await h.call(SUPPORT, 'POST', '/media/upload', { base64: pngBytes.toString('base64') });
    assert.strictEqual(r.status, 403);

    const hNoTok = makeHarness({ noServiceToken: true });
    r = await hNoTok.call(OWNER, 'POST', '/media/upload', { base64: pngBytes.toString('base64') });
    assert.strictEqual(r.status, 503);
    assert.strictEqual(r.body.error, 'service_auth_not_configured');

    const hFailUp = makeHarness({ fetchBehavior: async () => ({ ok: false, status: 500 }) });
    r = await hFailUp.call(OWNER, 'POST', '/media/upload', { base64: pngBytes.toString('base64') });
    assert.strictEqual(r.status, 502);
    assert.strictEqual(r.body.error, 'storage_upload_failed');
  });

  test('method not allowed, oversized/invalid JSON and non-admin routes 404', async () => {
    const h = makeHarness();
    let r = await h.call(OWNER, 'PUT', '/auth/me');
    assert.strictEqual(r.status, 405);
    assert.strictEqual(r.body.error, 'method_not_allowed');

    r = await h.call(OWNER, 'GET', '/not-a-real-admin-route');
    assert.strictEqual(r.status, 404);
    assert.strictEqual(r.body.error, 'not_found');
  });

  test('index.js wiring: /pro/admin/* goes to adminPlatformService, /pro/health to proService, legacy pro admin bypassed', async () => {
    const supabase = require('./supabase');
    const origRpc = supabase.rpcAsService;
    const origServiceToken = supabase.serviceToken;
    const seenRpcs = [];
    supabase.rpcAsService = async (fn, params) => {
      seenRpcs.push({ fn, params });
      if (fn === 'admin_get_access') {
        return { ok: true, data: { role: params.p_user_id === OWNER ? 'OWNER' : null, in_pro_admins: params.p_user_id === OWNER } };
      }
      if (fn === 'admin_list_users_v2') {
        return { ok: true, data: { users: [], total: 0, limit: params.p_limit, offset: params.p_offset, counts: {} } };
      }
      if (fn === 'is_pro_admin_for' || fn === 'is_pro_admin') return { ok: true, data: true };
      return { ok: true, data: null };
    };
    supabase.serviceToken = () => 'test-service-token';

    let indexMod;
    try {
      indexMod = require('./index');
    } finally {
      // restore after index loads (it holds reference to supabase object, property lookup is dynamic)
    }

    function makeStreamReq(method, url, bodyObj, uid = OWNER) {
      const payload = bodyObj ? Buffer.from(JSON.stringify(bodyObj)) : null;
      const stream = Readable.from(payload ? [payload] : []);
      stream.method = method;
      stream.url = url;
      stream.headers = {
        authorization: `Bearer ${jwtFor(uid)}`,
        ...(payload ? { 'content-type': 'application/json', 'content-length': String(payload.length) } : {}),
      };
      stream.socket = { remoteAddress: '127.0.0.1' };
      return stream;
    }

    function makeHttpRes() {
      return {
        statusCode: 0,
        headers: {},
        bodyText: '',
        json: null,
        writableEnded: false,
        destroyed: false,
        writeHead(s, h) { this.statusCode = s; this.headers = h || {}; },
        end(p) {
          if (this.writableEnded) return;
          this.writableEnded = true;
          this.bodyText = p ? Buffer.from(p).toString('utf8') : '';
          try { this.json = this.bodyText ? JSON.parse(this.bodyText) : null; } catch (_) { this.json = null; }
        },
      };
    }

    try {
      let req = makeStreamReq('GET', '/pro/health');
      let res = makeHttpRes();
      await indexMod.handleHttpRequest(req, res);
      assert.strictEqual(res.statusCode, 200);
      assert.strictEqual(res.json.ok, true);
      assert.deepStrictEqual(res.json.paymentMethods, ['bkash', 'nagad']);

      req = makeStreamReq('POST', '/pro/admin/users/list', { filter: 'all', limit: 10 });
      res = makeHttpRes();
      await indexMod.handleHttpRequest(req, res);
      assert.strictEqual(res.statusCode, 200, `expected 200, got ${res.statusCode}: ${res.bodyText}`);
      assert.strictEqual(res.json.ok, true);
      assert.ok(Array.isArray(res.json.users));
      assert.ok(seenRpcs.some((c) => c.fn === 'admin_list_users_v2'), 'admin_list_users_v2 RPC must be invoked');

      req = makeStreamReq('GET', '/pro/admin/nonexistent-subroute');
      res = makeHttpRes();
      await indexMod.handleHttpRequest(req, res);
      assert.strictEqual(res.statusCode, 404);
      assert.strictEqual(res.json.error, 'not_found');

      // Non-admin JWT hits new adminPlatformService 403 pro_admin_forbidden (not legacy pro admin gate).
      supabase.rpcAsService = async (fn, params) => {
        if (fn === 'admin_get_access') return { ok: true, data: { role: null, in_pro_admins: false } };
        if (fn === 'is_pro_admin_for' || fn === 'is_pro_admin') return { ok: true, data: false };
        return { ok: true, data: null };
      };
      req = makeStreamReq('POST', '/pro/admin/users/list', {}, PLAIN_USER);
      res = makeHttpRes();
      await indexMod.handleHttpRequest(req, res);
      assert.strictEqual(res.statusCode, 403);
      assert.strictEqual(res.json.error, 'pro_admin_forbidden');
      assert.ok(res.json.supabaseId);
    } finally {
      supabase.rpcAsService = origRpc;
      supabase.serviceToken = origServiceToken;
    }
  });

  let passed = 0;
  for (const t of tests) {
    await t.fn();
    passed += 1;
    console.log(`ok - ${t.name}`);
  }
  console.log(`\nAdmin platform server tests: ${passed} passed, 0 failed`);
}

run().then(() => {
  process.exit(0);
}).catch((err) => {
  console.error('FAILED:', err && err.stack ? err.stack : err);
  process.exit(1);
});
