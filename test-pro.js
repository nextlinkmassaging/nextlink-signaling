'use strict';

/**
 * Offline unit tests for NextLink Pro server bridge (proRoutes.js).
 * Zero network calls: Supabase rpcAsService is mocked via dependency injection.
 * Run: node server/test-pro.js
 */

const assert = require('assert');
const {
  createProService,
  normalizeDecision,
  parsePriceBdt,
  parseOrderStatusFilter,
  PENDING_TTL_MS,
} = require('./proRoutes');

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const DB_ADMIN_ID = '22222222-2222-4222-8222-222222222222';
const NORMAL_ID = '33333333-3333-4333-8333-333333333333';
const TARGET_ID = '44444444-4444-4444-8444-444444444444';
const ORDER_ID = '55555555-5555-4555-8555-555555555555';

function makeHarness(options = {}) {
  const calls = [];
  const rpcResults = options.rpcResults || {};
  const adminCheck = options.dbAdminResult !== undefined ? options.dbAdminResult : false;
  const supabaseApi = {
    async rpcAsService(fn, body) {
      calls.push({ fn, body });
      if (fn === 'is_pro_admin_for') {
        return { ok: true, status: 200, data: adminCheck };
      }
      if (Object.prototype.hasOwnProperty.call(rpcResults, fn)) {
        const val = rpcResults[fn];
        return typeof val === 'function' ? val(body) : val;
      }
      return { ok: true, status: 200, data: { echoed: fn } };
    },
  };

  const currentUser = { userId: options.userId || ADMIN_ID };
  const env = options.env || { PRO_ADMIN_USER_IDS: ADMIN_ID };
  const service = createProService({ supabaseApi, env, logger: () => {} });

  async function request(method, path, body, rawBody) {
    const out = { status: 0, json: null };
    const req = {
      method,
      url: path,
      headers: {},
      body,
    };
    const res = {};
    const deps = {
      requireAuthUser(r, s) {
        if (options.unauthenticated) {
          out.status = 401;
          out.json = { ok: false, error: 'unauthorized' };
          return null;
        }
        return { userId: currentUser.userId, rawJwt: 'test-jwt' };
      },
      async readJsonBody(r) {
        if (rawBody !== undefined) return JSON.parse(rawBody);
        return r.body || {};
      },
      sendJson(s, status, payload) {
        out.status = status;
        out.json = payload;
      },
    };
    const pathname = path.split('?')[0];
    const handled = await service.handleHttp(req, res, pathname, deps);
    return { handled, status: out.status, json: out.json };
  }

  return { service, calls, request, currentUser };
}

const tests = [
  {
    name: 'pure helpers normalize decisions, prices, statuses safely',
    fn: () => {
      assert.strictEqual(normalizeDecision('APPROVED'), 'approve');
      assert.strictEqual(normalizeDecision('Reject'), 'reject');
      assert.strictEqual(normalizeDecision('delete'), null);
      assert.strictEqual(parsePriceBdt(5000), 5000);
      assert.strictEqual(parsePriceBdt('125.50'), 125.5);
      assert.strictEqual(parsePriceBdt(-1), null);
      assert.strictEqual(parsePriceBdt('abc'), null);
      assert.strictEqual(parsePriceBdt(true), null);
      assert.strictEqual(parsePriceBdt(null), null);
      assert.strictEqual(parseOrderStatusFilter('pending'), 'PENDING');
      assert.strictEqual(parseOrderStatusFilter('all'), null);
      assert.strictEqual(parseOrderStatusFilter('bogus'), undefined);
      assert.strictEqual(PENDING_TTL_MS, 7 * 24 * 60 * 60 * 1000);
    },
  },
  {
    name: 'non-/pro routes are not handled',
    fn: async () => {
      const h = makeHarness();
      const r = await h.request('GET', '/call-status');
      assert.strictEqual(r.handled, false);
      assert.strictEqual(h.calls.length, 0);
    },
  },
  {
    name: '/pro/health is public and exposes exact payment number without secrets',
    fn: async () => {
      const h = makeHarness({ unauthenticated: true });
      const r = await h.request('GET', '/pro/health');
      assert.strictEqual(r.handled, true);
      assert.strictEqual(r.status, 200);
      assert.strictEqual(r.json.paymentNumber, '01867525272');
      assert.deepStrictEqual(r.json.paymentMethods, ['bkash', 'nagad']);
      assert.strictEqual(r.json.membershipPlans.length, 4);
      assert.strictEqual(JSON.stringify(r.json).includes('service_role'), false);
    },
  },
  {
    name: 'unauthenticated caller cannot use admin routes',
    fn: async () => {
      const h = makeHarness({ unauthenticated: true });
      const r = await h.request('POST', '/pro/admin/orders/review', { orderId: ORDER_ID, decision: 'approve' });
      assert.strictEqual(r.status, 401);
      assert.strictEqual(h.calls.length, 0);
    },
  },
  {
    name: 'non-admin authenticated user gets 403 and no RPC executed',
    fn: async () => {
      const h = makeHarness({ userId: NORMAL_ID, env: { PRO_ADMIN_USER_IDS: ADMIN_ID }, dbAdminResult: false });
      const r = await h.request('POST', '/pro/admin/orders/review', { orderId: ORDER_ID, decision: 'approve' });
      assert.strictEqual(r.status, 403);
      assert.strictEqual(r.json.error, 'pro_admin_forbidden');
      assert.strictEqual(h.calls.length, 1);
      assert.strictEqual(h.calls[0].fn, 'is_pro_admin_for');
    },
  },
  {
    name: 'DB-backed pro admin (pro_admins / verification_admins) is accepted via is_pro_admin_for',
    fn: async () => {
      const h = makeHarness({ userId: DB_ADMIN_ID, env: { PRO_ADMIN_USER_IDS: '' }, dbAdminResult: true });
      const r = await h.request('POST', '/pro/admin/orders/review', {
        orderId: ORDER_ID,
        decision: 'APPROVE',
        note: 'Verified bKash send money',
        p_actor: 'spoof-attempt',
        actor: NORMAL_ID,
      });
      assert.strictEqual(r.status, 200);
      const reviewCalls = h.calls.filter((c) => c.fn === 'admin_review_pro_order');
      assert.strictEqual(reviewCalls.length, 1);
      assert.strictEqual(reviewCalls[0].body.p_actor, DB_ADMIN_ID, 'actor must be caller, never body-supplied');
      assert.strictEqual(reviewCalls[0].body.p_decision, 'approve');
      assert.strictEqual(reviewCalls[0].body.p_review_note, 'Verified bKash send money');
    },
  },
  {
    name: 'orders list validates status and forwards bounded params to service RPC',
    fn: async () => {
      const h = makeHarness();
      const ok = await h.request('GET', '/pro/admin/orders/list?status=pending&limit=500&search=9HX');
      assert.strictEqual(ok.status, 200);
      const c = h.calls.find((x) => x.fn === 'admin_list_pro_orders');
      assert.deepStrictEqual(c.body, { p_status: 'PENDING', p_limit: 200, p_search: '9HX' });

      const bad = await h.request('GET', '/pro/admin/orders/list?status=MAYBE');
      assert.strictEqual(bad.status, 400);
    },
  },
  {
    name: 'order review rejects invalid order id or decision without RPC',
    fn: async () => {
      const h = makeHarness();
      const r1 = await h.request('POST', '/pro/admin/orders/review', { orderId: 'bad', decision: 'approve' });
      assert.strictEqual(r1.status, 400);
      const r2 = await h.request('POST', '/pro/admin/orders/review', { orderId: ORDER_ID, decision: 'expire' });
      assert.strictEqual(r2.status, 400);
      assert.strictEqual(h.calls.filter((c) => c.fn === 'admin_review_pro_order').length, 0);
    },
  },
  {
    name: 'badge review forwards badgeType/note and caller actor, never auto-approves anything itself',
    fn: async () => {
      const h = makeHarness();
      const r = await h.request('POST', '/pro/admin/badges/review', {
        userId: TARGET_ID,
        decision: 'approved',
        badgeType: 'GOLD',
        note: 'Checked national ID manually',
      });
      assert.strictEqual(r.status, 200);
      const c = h.calls.find((x) => x.fn === 'admin_review_badge_request');
      assert.deepStrictEqual(c.body, {
        p_user_id: TARGET_ID.toLowerCase(),
        p_decision: 'approve',
        p_review_note: 'Checked national ID manually',
        p_badge_type: 'gold',
        p_actor: ADMIN_ID,
      });
    },
  },
  {
    name: 'badge review validates badge type and user id',
    fn: async () => {
      const h = makeHarness();
      const r1 = await h.request('POST', '/pro/admin/badges/review', { userId: TARGET_ID, decision: 'reject', badgeType: 'rainbow' });
      assert.strictEqual(r1.status, 400);
      const r2 = await h.request('POST', '/pro/admin/badges/review', { userId: 'nope', decision: 'approve' });
      assert.strictEqual(r2.status, 400);
    },
  },
  {
    name: 'plan price update calls admin_set_pro_plan_price and rejects bad prices',
    fn: async () => {
      const h = makeHarness();
      const ok = await h.request('POST', '/pro/admin/plans/price', { productId: 'badge_gold', priceBdt: '1800' });
      assert.strictEqual(ok.status, 200);
      const c = h.calls.find((x) => x.fn === 'admin_set_pro_plan_price');
      assert.deepStrictEqual(c.body, { p_product_id: 'badge_gold', p_price_bdt: 1800, p_actor: ADMIN_ID });

      const bad = await h.request('POST', '/pro/admin/plans/price', { productId: 'badge_gold', priceBdt: -5 });
      assert.strictEqual(bad.status, 400);
    },
  },
  {
    name: 'entitlement revoke and audit list call correct service RPCs',
    fn: async () => {
      const h = makeHarness();
      const r1 = await h.request('POST', '/pro/admin/entitlements/revoke', { userId: TARGET_ID, productId: 'membership_1_month', reason: 'chargeback' });
      assert.strictEqual(r1.status, 200);
      const c1 = h.calls.find((x) => x.fn === 'admin_revoke_pro_entitlement');
      assert.strictEqual(c1.body.p_actor, ADMIN_ID);
      assert.strictEqual(c1.body.p_reason, 'chargeback');

      const r2 = await h.request('GET', '/pro/admin/audit?limit=25');
      assert.strictEqual(r2.status, 200);
      const c2 = h.calls.find((x) => x.fn === 'admin_list_pro_audit_logs');
      assert.deepStrictEqual(c2.body, { p_limit: 25 });
    },
  },
  {
    name: 'upstream SQL errors map to safe HTTP status and message',
    fn: async () => {
      const h = makeHarness({
        rpcResults: {
          admin_review_pro_order: {
            ok: false,
            status: 400,
            data: { code: '22023', message: 'Order is already APPROVED and cannot transition to REJECTED' },
          },
        },
      });
      const r = await h.request('POST', '/pro/admin/orders/review', { orderId: ORDER_ID, decision: 'reject' });
      assert.strictEqual(r.status, 400);
      assert.strictEqual(r.json.ok, false);
      assert.ok(r.json.error.includes('already APPROVED'));
    },
  },
  {
    name: 'unknown admin subroute returns 404',
    fn: async () => {
      const h = makeHarness();
      const r = await h.request('POST', '/pro/admin/does-not-exist', {});
      assert.strictEqual(r.status, 404);
    },
  },
  {
    name: 'sweepOnce calls service-only sweep RPC and guards concurrent overlap',
    fn: async () => {
      let release;
      const gate = new Promise((resolve) => { release = resolve; });
      let count = 0;
      const supabaseApi = {
        async rpcAsService(fn) {
          if (fn === 'sweep_expired_pro_orders') {
            count += 1;
            await gate;
            return { ok: true, status: 200, data: { expired_count: 3 } };
          }
          return { ok: true, data: false };
        },
      };
      const service = createProService({ supabaseApi, env: {}, logger: () => {} });
      const p1 = service.sweepOnce();
      const p2 = await service.sweepOnce();
      assert.strictEqual(p2.skipped, true);
      release();
      const r1 = await p1;
      assert.strictEqual(r1.ok, true);
      assert.strictEqual(r1.expired, 3);
      assert.strictEqual(count, 1);

      // start/stop is idempotent and creates no leftover interval
      service.start();
      service.start();
      service.stop();
      service.stop();
    },
  },
];

// Keep single execution order so async assertions never interleave counters.
let sequentialPassed = 0;
let sequentialFailed = 0;
(async () => {
  for (const t of tests) {
    try {
      await t.fn();
      sequentialPassed += 1;
      console.log(`ok - ${t.name}`);
    } catch (err) {
      sequentialFailed += 1;
      console.error(`FAIL - ${t.name}`);
      console.error(err && err.stack ? err.stack : err);
    }
  }
  console.log(`\nPro server tests: ${sequentialPassed} passed, ${sequentialFailed} failed`);
  if (sequentialFailed > 0) process.exitCode = 1;
})();
