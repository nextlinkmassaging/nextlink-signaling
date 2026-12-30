'use strict';

process.env.SUPABASE_JWT_SECRET = process.env.SUPABASE_JWT_SECRET || 'test-jwt-secret-0123456789abcdef0123456789abcdef';

const assert = require('assert');
const crypto = require('crypto');
const auth = require('./auth');
const {
  base32Encode,
  base32Decode,
  generateSecret,
  hotp,
  totpCode,
  verifyTotp,
  otpauthUrl,
  signTicket,
  verifyTicket,
} = require('./adminTotp');
const {
  ROLES,
  ALL_PERMISSIONS,
  ROLE_PERMISSIONS,
  BAN_REASON_PRESETS,
  BAN_TYPES,
  DURATION_PRESETS,
  effectivePermissions,
  hasPermission,
  createAdminAuthorizer,
} = require('./adminRbac');

const SECRET_B32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"
const TICKET_SECRET = 'ticket-hmac-secret-for-tests-abcdef1234567890';

function b64url(s) {
  return Buffer.from(s).toString('base64').replace(/=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function jwtFor(sub, iatSec) {
  const now = Math.floor(Date.now() / 1000);
  const iat = Number.isFinite(iatSec) ? iatSec : now;
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({
    sub,
    role: 'authenticated',
    aud: 'authenticated',
    iat,
    exp: now + 7200,
    iss: 'nextlink-bridge',
  }));
  const sig = crypto.createHmac('sha256', process.env.SUPABASE_JWT_SECRET)
    .update(`${header}.${payload}`).digest('base64')
    .replace(/=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return `${header}.${payload}.${sig}`;
}

function refTotp(asciiSecret, nowMs, step = 30, digits = 6) {
  const counter = Math.floor(nowMs / 1000 / step);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', Buffer.from(asciiSecret, 'utf8')).update(buf).digest();
  const off = h[h.length - 1] & 0xf;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % (10 ** digits)).padStart(digits, '0');
}

function makeReq(userId, opts = {}) {
  const headers = {};
  if (userId) headers.authorization = `Bearer ${jwtFor(userId, opts.iatSec)}`;
  if (opts.ticket) headers['x-admin-2fa'] = opts.ticket;
  headers['x-forwarded-for'] = opts.ip || '10.0.0.1';
  return { method: 'GET', headers, socket: { remoteAddress: opts.ip || '10.0.0.1' } };
}

function makeRes() {
  return { statusCode: 0, body: null };
}

const deps = {
  sendJson(res, status, body) {
    res.statusCode = status;
    res.body = body;
  },
  requireAuthUser(req) {
    const raw = req.headers && req.headers.authorization ? req.headers.authorization.slice(7) : '';
    const p = auth.verifyToken(raw);
    return p ? { userId: p.sub, payload: p } : null;
  },
};

async function run() {
  const tests = [];
  const test = (name, fn) => tests.push({ name, fn });

  test('base32 round-trip, RFC vectors, secret generation', () => {
    assert.strictEqual(Buffer.from(base32Decode(SECRET_B32)).toString('ascii'), '12345678901234567890');
    assert.strictEqual(base32Encode(Buffer.from('foobar', 'ascii')), 'MZXW6YTBOI');
    for (const s of ['a', 'ab', 'abc', 'abcd', 'abcde', 'nextlink-admin-secret']) {
      assert.strictEqual(Buffer.from(base32Decode(base32Encode(Buffer.from(s)))).toString('utf8'), s);
    }
    assert.throws(() => base32Decode('not valid !!'), /invalid_base32_secret/);
    const gen = generateSecret();
    assert.strictEqual(gen.length, 32);
    assert.strictEqual(base32Decode(gen).length, 20);
  });

  test('RFC 4226 HOTP and RFC 6238 TOTP vectors', () => {
    const expectedHotp = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
    expectedHotp.forEach((code, counter) => assert.strictEqual(hotp(SECRET_B32, counter), code));
    assert.strictEqual(totpCode(SECRET_B32, { nowMs: 59 * 1000 }), '287082');
    assert.strictEqual(totpCode(SECRET_B32, { nowMs: 59 * 1000, digits: 8 }), '94287082');
    const t = 1_700_000_123_000;
    assert.strictEqual(totpCode(SECRET_B32, { nowMs: t }), refTotp('12345678901234567890', t));
    assert.strictEqual(verifyTotp(totpCode(SECRET_B32, { nowMs: t }), SECRET_B32, { nowMs: t }), true);
  });

  test('verifyTotp window, malformed input and bad secret handling', () => {
    const t = 1_700_000_000_000;
    const plus1 = totpCode(SECRET_B32, { nowMs: t, counterOffset: 1 });
    const minus1 = totpCode(SECRET_B32, { nowMs: t, counterOffset: -1 });
    const plus3 = totpCode(SECRET_B32, { nowMs: t, counterOffset: 3 });
    assert.strictEqual(verifyTotp(plus1, SECRET_B32, { nowMs: t, window: 1 }), true);
    assert.strictEqual(verifyTotp(minus1, SECRET_B32, { nowMs: t, window: 1 }), true);
    assert.strictEqual(verifyTotp(plus1, SECRET_B32, { nowMs: t, window: 0 }), false);
    assert.strictEqual(verifyTotp(plus3, SECRET_B32, { nowMs: t, window: 1 }), false);
    assert.strictEqual(verifyTotp('12345', SECRET_B32, { nowMs: t }), false);
    assert.strictEqual(verifyTotp('abcdef', SECRET_B32, { nowMs: t }), false);
    assert.strictEqual(verifyTotp('', SECRET_B32, { nowMs: t }), false);
    assert.strictEqual(verifyTotp('123456', 'not base32 ***', { nowMs: t }), false);
  });

  test('otpauth url format', () => {
    const url = otpauthUrl({ secret: SECRET_B32, issuer: 'NextLink Admin', account: 'boss@nextlink' });
    assert.ok(url.startsWith('otpauth://totp/NextLink%20Admin'));
    assert.ok(url.includes(`secret=${SECRET_B32}`));
    assert.ok(url.includes('algorithm=SHA1'));
    assert.ok(url.includes('digits=6'));
    assert.ok(url.includes('period=30'));
  });

  test('ticket sign/verify, tamper, wrong user, wrong secret, expiry', () => {
    const u1 = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
    const u2 = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    const t = signTicket(u1, TICKET_SECRET, 60_000);
    assert.strictEqual(verifyTicket(t, u1, TICKET_SECRET, Date.now()), true);
    assert.strictEqual(verifyTicket(t, u2, TICKET_SECRET, Date.now()), false);
    assert.strictEqual(verifyTicket(t, u1, 'other-secret', Date.now()), false);
    const parts = t.split('.');
    const tampered = `${parts[0].slice(0, -2)}xx.${parts[1]}`;
    assert.strictEqual(verifyTicket(tampered, u1, TICKET_SECRET, Date.now()), false);
    const shortTtl = signTicket(u1, TICKET_SECRET, 1000);
    assert.strictEqual(verifyTicket(shortTtl, u1, TICKET_SECRET, Date.now() + 5000), false);
    assert.throws(() => signTicket(u1, ''), /ticket_secret_not_configured/);
  });

  test('RBAC permission counts and presets match spec', () => {
    assert.strictEqual(ALL_PERMISSIONS.length, 30);
    assert.strictEqual(new Set(ALL_PERMISSIONS).size, 30);
    assert.deepStrictEqual(ROLES, ['OWNER', 'SUPER_ADMIN', 'ADMIN', 'MODERATOR', 'SUPPORT']);
    assert.strictEqual(ROLE_PERMISSIONS.OWNER.length, 30);
    assert.strictEqual(ROLE_PERMISSIONS.SUPER_ADMIN.length, 28);
    assert.strictEqual(ROLE_PERMISSIONS.ADMIN.length, 27);
    assert.strictEqual(ROLE_PERMISSIONS.MODERATOR.length, 16);
    assert.strictEqual(ROLE_PERMISSIONS.SUPPORT.length, 8);
    assert.ok(!ROLE_PERMISSIONS.SUPER_ADMIN.includes('admins.manage'));
    assert.ok(!ROLE_PERMISSIONS.SUPER_ADMIN.includes('settings.manage'));
    assert.ok(!ROLE_PERMISSIONS.ADMIN.includes('users.ban.perm'));
    for (const role of ROLES) {
      for (const p of ROLE_PERMISSIONS[role]) assert.ok(ALL_PERMISSIONS.includes(p), `${role}:${p}`);
    }
    assert.strictEqual(BAN_TYPES.length, 8);
    assert.strictEqual(BAN_REASON_PRESETS.length, 11);
    assert.strictEqual(DURATION_PRESETS.length, 11);
    assert.deepStrictEqual(effectivePermissions('SUPPORT', null), ROLE_PERMISSIONS.SUPPORT);
    assert.deepStrictEqual(effectivePermissions('OWNER', ['users.view', 'bogus.perm', 'users.view']), ['users.view']);
    assert.strictEqual(hasPermission(['users.view'], 'users.view'), true);
    assert.strictEqual(hasPermission(['users.view'], null), true);
    assert.strictEqual(hasPermission(null, 'users.view'), false);
  });

  function makeAuthorizer(opts = {}) {
    const calls = [];
    const accessMap = opts.accessMap || {};
    const supabaseApi = {
      rpcAsService: async (fn, params) => {
        calls.push({ fn, params });
        if (fn === 'admin_get_access') {
          if (opts.accessMissingSql) {
            return { ok: false, status: 404, data: { code: 'PGRST202', message: 'Could not find the function public.admin_get_access in the schema cache' } };
          }
          return { ok: true, data: accessMap[params.p_user_id] || { role: null, permissions: null, in_pro_admins: false } };
        }
        if (fn === 'is_pro_admin_for') {
          return { ok: true, data: (opts.legacyIds || new Set()).has(params.p_user) };
        }
        if (fn === 'admin_record_login_event') return { ok: true, data: {} };
        throw new Error(`unexpected rpc ${fn}`);
      },
    };
    const authorizer = createAdminAuthorizer({
      supabaseApi,
      authApi: auth,
      env: opts.env || {},
      secret: TICKET_SECRET,
      settingsProvider: opts.settingsProvider || (async () => null),
      accessTtlMs: 1000,
      rateLimitPerMin: opts.rateLimitPerMin,
      nowMs: opts.nowMs,
    });
    return { authorizer, calls, supabaseApi };
  }

  test('requireAdmin auth, non-admin 403, role permission checks', async () => {
    const uidSupport = '10000000-0000-0000-0000-000000000001';
    const uidLegacy = '10000000-0000-0000-0000-000000000002';
    const uidPlain = '10000000-0000-0000-0000-000000000003';
    const { authorizer } = makeAuthorizer({
      accessMap: {
        [uidSupport]: { role: 'SUPPORT', in_pro_admins: true },
        [uidLegacy]: { role: null, in_pro_admins: true },
      },
    });

    let res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(null), res, deps, 'dashboard.view'), null);
    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.error, 'unauthorized');

    res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uidPlain), res, deps, null), null);
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(res.body.error, 'pro_admin_forbidden');
    assert.strictEqual(res.body.supabaseId, uidPlain);

    res = makeRes();
    const ctx = await authorizer.requireAdmin(makeReq(uidSupport), res, deps, 'payments.view');
    assert.ok(ctx);
    assert.strictEqual(ctx.role, 'SUPPORT');
    assert.strictEqual(ctx.permissions.length, 8);

    res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uidSupport), res, deps, 'users.ban.temp'), null);
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(res.body.error, 'permission_denied:users.ban.temp');

    res = makeRes();
    const legacyCtx = await authorizer.requireAdmin(makeReq(uidLegacy), res, deps, 'users.ban.temp');
    assert.ok(legacyCtx);
    assert.strictEqual(legacyCtx.role, 'ADMIN');
  });

  test('env PRO_ADMIN_USER_IDS forces OWNER with all permissions', async () => {
    const uidEnv = '20000000-0000-0000-0000-000000000001';
    const { authorizer } = makeAuthorizer({
      env: { PRO_ADMIN_USER_IDS: `${uidEnv.toUpperCase()}` },
      accessMap: { [uidEnv]: { role: 'SUPPORT' } },
    });
    const ctx = await authorizer.requireAdmin(makeReq(uidEnv), makeRes(), deps, 'settings.manage');
    assert.ok(ctx);
    assert.strictEqual(ctx.role, 'OWNER');
    assert.strictEqual(ctx.envOwner, true);
    assert.strictEqual(ctx.permissions.length, 30);
  });

  test('missing admin_get_access SQL falls back to is_pro_admin_for with p_user', async () => {
    const uidLegacy = '30000000-0000-0000-0000-000000000001';
    const uidNo = '30000000-0000-0000-0000-000000000002';
    const { authorizer, calls } = makeAuthorizer({
      accessMissingSql: true,
      legacyIds: new Set([uidLegacy]),
    });
    const ctx = await authorizer.requireAdmin(makeReq(uidLegacy), makeRes(), deps, 'badges.manage');
    assert.ok(ctx);
    assert.strictEqual(ctx.role, 'ADMIN');
    assert.strictEqual(ctx.legacyFallback, true);
    assert.strictEqual(ctx.sqlMissing, true);
    const legacyCall = calls.find((c) => c.fn === 'is_pro_admin_for');
    assert.ok(legacyCall);
    assert.deepStrictEqual(legacyCall.params, { p_user: uidLegacy });

    const res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uidNo), res, deps, null), null);
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(res.body.error, 'pro_admin_forbidden');
  });

  test('2FA ticket gate and owner enrollment policy', async () => {
    const uid2fa = '40000000-0000-0000-0000-000000000001';
    const uidOther = '40000000-0000-0000-0000-000000000002';
    const { authorizer } = makeAuthorizer({
      accessMap: {
        [uid2fa]: { role: 'ADMIN', two_fa_enabled: true },
        [uidOther]: { role: 'ADMIN', two_fa_enabled: true },
      },
    });

    let res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uid2fa), res, deps, 'users.view'), null);
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(res.body.error, 'admin_2fa_required');

    res = makeRes();
    const wrongTicket = signTicket(uidOther, TICKET_SECRET);
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uid2fa, { ticket: wrongTicket }), res, deps, 'users.view'), null);
    assert.strictEqual(res.body.error, 'admin_2fa_required');

    res = makeRes();
    const goodTicket = signTicket(uid2fa, TICKET_SECRET);
    const ctx = await authorizer.requireAdmin(makeReq(uid2fa, { ticket: goodTicket }), res, deps, 'users.view');
    assert.ok(ctx);
    assert.strictEqual(ctx.hasValid2faTicket, true);

    // Owner enrollment requirement
    const uidOwner = '40000000-0000-0000-0000-0000000000aa';
    const enroll = makeAuthorizer({
      accessMap: { [uidOwner]: { role: 'OWNER', two_fa_enabled: false } },
      settingsProvider: async () => ({ security_policy: { require2faForOwners: true } }),
    }).authorizer;
    res = makeRes();
    assert.strictEqual(await enroll.requireAdmin(makeReq(uidOwner), res, deps, 'dashboard.view'), null);
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(res.body.error, 'admin_2fa_enrollment_required');
    const skipCtx = await enroll.requireAdmin(makeReq(uidOwner), makeRes(), deps, 'dashboard.view', { skip2fa: true });
    assert.ok(skipCtx);
  });

  test('session revocation and max session age checks', async () => {
    const uidAdmin = '50000000-0000-0000-0000-000000000001';
    const nowSec = Math.floor(Date.now() / 1000);

    let h = makeAuthorizer({
      accessMap: {
        [uidAdmin]: { role: 'ADMIN', admin_sessions_revoked_at: new Date(Date.now() + 60_000).toISOString() },
      },
    });
    let res = makeRes();
    assert.strictEqual(await h.authorizer.requireAdmin(makeReq(uidAdmin, { iatSec: nowSec }), res, deps, 'users.view'), null);
    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.error, 'admin_session_revoked');

    h = makeAuthorizer({
      accessMap: {
        [uidAdmin]: { role: 'ADMIN', sessions_revoked_at: new Date(Date.now() + 60_000).toISOString() },
      },
    });
    res = makeRes();
    assert.strictEqual(await h.authorizer.requireAdmin(makeReq(uidAdmin, { iatSec: nowSec }), res, deps, 'users.view'), null);
    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.error, 'session_revoked');

    h = makeAuthorizer({
      accessMap: {
        [uidAdmin]: { role: 'ADMIN', sessions_revoked_at: new Date(nowSec * 1000 - 4 * 3600_000).toISOString() },
      },
      settingsProvider: async () => ({ session_policy: { adminSessionMaxAgeHours: 2 } }),
    });
    res = makeRes();
    assert.strictEqual(
      await h.authorizer.requireAdmin(makeReq(uidAdmin, { iatSec: nowSec - 3 * 3600 }), res, deps, 'users.view'),
      null
    );
    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.error, 'session_expired');
    const okCtx = await h.authorizer.requireAdmin(makeReq(uidAdmin, { iatSec: nowSec - 3600 }), makeRes(), deps, 'users.view');
    assert.ok(okCtx);
  });

  test('lockout after maxLoginAttempts permission denials, scoped to IP hash', async () => {
    const uid = '60000000-0000-0000-0000-000000000001';
    const { authorizer } = makeAuthorizer({
      accessMap: { [uid]: { role: 'SUPPORT' } },
      settingsProvider: async () => ({ session_policy: { maxLoginAttempts: 3, lockoutMinutes: 10 } }),
    });

    for (let i = 1; i <= 3; i += 1) {
      const res = makeRes();
      const ctx = await authorizer.requireAdmin(makeReq(uid, { ip: '10.9.9.1' }), res, deps, 'users.ban.perm');
      assert.strictEqual(ctx, null);
      if (i < 3) {
        assert.strictEqual(res.statusCode, 403);
        assert.strictEqual(res.body.error, 'permission_denied:users.ban.perm');
      } else {
        assert.strictEqual(res.statusCode, 429);
        assert.strictEqual(res.body.error, 'admin_locked_out');
        assert.ok(res.body.retryAfterSec >= 1);
      }
    }

    let res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uid, { ip: '10.9.9.1' }), res, deps, 'dashboard.view'), null);
    assert.strictEqual(res.statusCode, 429);
    assert.strictEqual(res.body.error, 'admin_locked_out');

    // Different IP is unaffected.
    const ctxOtherIp = await authorizer.requireAdmin(makeReq(uid, { ip: '10.9.9.2' }), makeRes(), deps, 'dashboard.view');
    assert.ok(ctxOtherIp);

    authorizer.clearFailures(uid, makeReq(uid, { ip: '10.9.9.1' }));
    const ctxCleared = await authorizer.requireAdmin(makeReq(uid, { ip: '10.9.9.1' }), makeRes(), deps, 'dashboard.view');
    assert.ok(ctxCleared);
  });

  test('per-user rate limit returns 429 rate_limited', async () => {
    const uid = '70000000-0000-0000-0000-000000000001';
    const { authorizer } = makeAuthorizer({
      accessMap: { [uid]: { role: 'OWNER' } },
      rateLimitPerMin: 4,
    });
    for (let i = 0; i < 4; i += 1) {
      const ctx = await authorizer.requireAdmin(makeReq(uid), makeRes(), deps, 'dashboard.view');
      assert.ok(ctx, `call ${i + 1} should pass`);
    }
    const res = makeRes();
    assert.strictEqual(await authorizer.requireAdmin(makeReq(uid), res, deps, 'dashboard.view'), null);
    assert.strictEqual(res.statusCode, 429);
    assert.strictEqual(res.body.error, 'rate_limited');
  });

  let passed = 0;
  for (const t of tests) {
    await t.fn();
    passed += 1;
    console.log(`ok - ${t.name}`);
  }
  console.log(`\nAdmin TOTP/RBAC server tests: ${passed} passed, 0 failed`);
}

run().then(() => {
  process.exit(0);
}).catch((err) => {
  console.error('FAILED:', err && err.stack ? err.stack : err);
  process.exit(1);
});
