'use strict';

const assert = require('assert');
const { createBanGuard } = require('./banGuard');

const U1 = '11111111-1111-1111-1111-111111111111';
const U2 = '22222222-2222-2222-2222-222222222222';
const U3 = '33333333-3333-3333-3333-333333333333';
const U4 = '44444444-4444-4444-4444-444444444444';
const A = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
const B = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
const C = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
const D = 'dddddddd-dddd-dddd-dddd-dddddddddddd';
const E = 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee';
const F = 'ffffffff-ffff-ffff-ffff-ffffffffffff';
const G = '99999999-9999-9999-9999-999999999999';

function makeMockSupabase(overrides = {}) {
  const calls = [];
  const handlers = { ...overrides };
  return {
    calls,
    handlers,
    api: {
      rpcAsService: async (fn, params) => {
        calls.push({ fn, params });
        if (handlers[fn]) return handlers[fn](params);
        return { ok: false, status: 404, data: { code: 'PGRST202', message: `Could not find the function public.${fn} in the schema cache` } };
      },
    },
  };
}

async function run() {
  const tests = [];
  const test = (name, fn) => tests.push({ name, fn });

  const realNow = Date.now;
  let fakeNow = 1_800_000_000_000;
  Date.now = () => fakeNow;

  try {
    test('local temp ban, suspension, restrictions auto-expire without network I/O', async () => {
      const { api, calls } = makeMockSupabase();
      const guard = createBanGuard({ supabaseApi: api });

      guard.setLocalState(U1, {
        is_banned: true,
        ban_type: 'temporary',
        ban_expires_at: new Date(fakeNow + 60_000).toISOString(),
        ban_reason: 'Spam',
      });
      assert.strictEqual(guard.isKnownBanned(U1), true);
      assert.strictEqual(guard.getLocalState(U1).reason, 'Spam');
      assert.strictEqual(guard.getLocalState(U1).banType, 'temporary');

      guard.setLocalState(U2, {
        account_status: 'suspended',
        suspension_expires_at: new Date(fakeNow + 30_000).toISOString(),
        restrictions: { story: true, messaging: true, group: false },
        restriction_expires_at: new Date(fakeNow + 45_000).toISOString(),
      });
      assert.strictEqual(guard.isSuspended(U2), true);
      assert.strictEqual(guard.isRestricted(U2, 'stories'), true);
      assert.strictEqual(guard.isRestricted(U2, 'story'), true);
      assert.strictEqual(guard.isRestricted(U2, 'messaging'), true);
      assert.strictEqual(guard.isRestricted(U2, 'groups'), false);

      fakeNow += 31_000;
      assert.strictEqual(guard.isSuspended(U2), false);
      assert.strictEqual(guard.isRestricted(U2, 'messaging'), true, 'restriction still active until 45s');
      assert.strictEqual(guard.isKnownBanned(U1), true, 'temp ban still active at 31s');

      fakeNow += 15_000; // now +46s total
      assert.strictEqual(guard.isRestricted(U2, 'messaging'), false);
      fakeNow += 15_000; // now +61s total
      assert.strictEqual(guard.isKnownBanned(U1), false);
      assert.strictEqual(calls.length, 0, 'sync helpers must not do network I/O');

      guard.setLocal(U3, true, 'legacy reason');
      assert.strictEqual(guard.isKnownBanned(U3), true);
      assert.strictEqual(await guard.checkUser(U3), true);
      assert.strictEqual(guard.getStatus().knownBannedCount >= 1, true);
    });

    test('session revocation compares iat seconds with 1s clock skew tolerance', () => {
      const { api } = makeMockSupabase();
      const guard = createBanGuard({ supabaseApi: api });
      const revokedMs = fakeNow;
      guard.setLocalState(U4, { sessions_revoked_at: new Date(revokedMs).toISOString() });
      const exactSec = Math.floor(revokedMs / 1000);
      assert.strictEqual(guard.isSessionRevoked(U4, exactSec - 5), true);
      assert.strictEqual(guard.isSessionRevoked(U4, exactSec + 5), false);
      assert.strictEqual(guard.isSessionRevoked(U4, 0), true);
      assert.strictEqual(guard.isSessionRevoked(U4, undefined), true);
      assert.strictEqual(guard.isSessionRevoked(U1, exactSec - 5), false);
    });

    test('checkFull fetches get_user_enforcement, caches within ttl, checkUser boolean', async () => {
      const { api, calls } = makeMockSupabase({
        get_user_enforcement: () => ({
          ok: true,
          data: {
            is_banned: true,
            ban_type: 'temporary',
            ban_expires_at: new Date(fakeNow + 120_000).toISOString(),
            account_status: 'active',
            restrictions: { calling: true },
          },
        }),
      });
      const guard = createBanGuard({ supabaseApi: api, ttlMs: 20_000 });
      const st = await guard.checkFull(U1);
      assert.strictEqual(st.banned, true);
      assert.strictEqual(st.suspended, false);
      assert.strictEqual(guard.isRestricted(U1, 'calling'), true);
      assert.strictEqual(guard.getStatus().sqlReady, true);

      const afterFirst = calls.filter((c) => c.fn === 'get_user_enforcement').length;
      await guard.checkFull(U1);
      assert.strictEqual(calls.filter((c) => c.fn === 'get_user_enforcement').length, afterFirst, 'cached within TTL');
      await guard.checkFull(U1, { force: true });
      assert.strictEqual(calls.filter((c) => c.fn === 'get_user_enforcement').length, afterFirst + 1);
      assert.strictEqual(await guard.checkUser(U1), true);
    });

    test('checkFull falls back to is_user_banned when get_user_enforcement SQL is missing', async () => {
      const { api, calls } = makeMockSupabase({
        get_user_enforcement: () => ({
          ok: false,
          status: 404,
          data: { code: 'PGRST202', message: 'Could not find the function public.get_user_enforcement in the schema cache' },
        }),
        is_user_banned: (params) => ({ ok: true, data: params.p_user_id === U1 }),
      });
      const guard = createBanGuard({ supabaseApi: api });
      assert.strictEqual((await guard.checkFull(U1)).banned, true);
      assert.strictEqual((await guard.checkFull(U2, { force: true })).banned, false);
      const fbCalls = calls.filter((c) => c.fn === 'is_user_banned');
      assert.strictEqual(fbCalls.length, 2);
      assert.deepStrictEqual(fbCalls[0].params, { p_user_id: U1 });
      assert.strictEqual(guard.getStatus().sqlReady, true);
    });

    test('network error fails open for unknown user, keeps known local ban on error', async () => {
      let failNetwork = true;
      const { api } = makeMockSupabase({
        get_user_enforcement: () => {
          if (failNetwork) return { ok: false, status: 0, error: 'network down' };
          return { ok: true, data: { is_banned: false } };
        },
      });
      const guard = createBanGuard({ supabaseApi: api, ttlMs: 10_000 });
      const unknownSt = await guard.checkFull(U3, { force: true });
      assert.strictEqual(unknownSt.banned, false);

      guard.setLocalState(U1, { is_banned: true, ban_reason: 'local' });
      fakeNow += 20_000; // expire cache TTL, localOverride still keeps entry in cache
      const knownSt = await guard.checkFull(U1, { force: true });
      assert.strictEqual(knownSt.banned, true);
      assert.strictEqual(guard.isKnownBanned(U1), true);

      failNetwork = false;
      const recovered = await guard.checkFull(U1, { force: true });
      assert.strictEqual(recovered.banned, false);
      assert.strictEqual(guard.isKnownBanned(U1), false);
    });

    test('refreshAllBanned full snapshot removes stale cache keys including local unbans', async () => {
      let snapshot = [
        { user_id: A, is_banned: true, ban_type: 'permanent' },
        B,
        { user_id: C, is_banned: false, account_status: 'suspended' },
      ];
      const { api } = makeMockSupabase({
        admin_moderation_snapshot: () => ({ ok: true, data: snapshot }),
      });
      const guard = createBanGuard({ supabaseApi: api });
      const r1 = await guard.refreshAllBanned();
      assert.strictEqual(r1.ok, true);
      assert.strictEqual(r1.full, true);
      assert.strictEqual(r1.count, 2);
      assert.strictEqual(guard.isKnownBanned(A), true);
      assert.strictEqual(guard.isKnownBanned(B), true);
      assert.strictEqual(guard.isKnownBanned(C), false);
      assert.strictEqual(guard.isSuspended(C), true);

      // Seed a stale non-override entry D and a fresh local override E not in DB.
      guard.setLocalState(D, { is_banned: true }, { localOverride: false });
      guard.setLocalState(E, { is_banned: true }); // localOverrideUntil = fakeNow + 15s

      // Unban B in DB; snapshot returns only A.
      snapshot = [{ user_id: A, is_banned: true, ban_type: 'permanent' }];
      const r2 = await guard.refreshAllBanned();
      assert.strictEqual(r2.ok, true);
      assert.strictEqual(guard.isKnownBanned(B), false, 'unbanned user must leave cache');
      assert.strictEqual(guard.isKnownBanned(D), false, 'stale non-override key deleted from cache');
      assert.strictEqual(guard.isKnownBanned(E), true, 'fresh local override preserved');
      assert.strictEqual(guard.isKnownBanned(A), true);
      assert.strictEqual(guard.getStatus().knownBannedCount, 2);
    });

    test('refreshAllBanned falls back to admin_banned_user_ids and reports missing SQL', async () => {
      let ids = [A, { user_id: F }, { id: G }];
      let bannedIdsMissing = false;
      const { api } = makeMockSupabase({
        admin_banned_user_ids: () => bannedIdsMissing
          ? { ok: false, status: 404, data: { code: 'PGRST202', message: 'Could not find the function' } }
          : { ok: true, data: ids },
      });
      const guard = createBanGuard({ supabaseApi: api });

      const r1 = await guard.refreshAllBanned();
      assert.strictEqual(r1.ok, true);
      assert.strictEqual(r1.full, false);
      assert.strictEqual(r1.count, 3);
      assert.strictEqual(guard.isKnownBanned(A), true);
      assert.strictEqual(guard.isKnownBanned(F), true);
      assert.strictEqual(guard.isKnownBanned(G), true);

      fakeNow += 20_000; // pass localOverride window
      ids = [F];
      const r2 = await guard.refreshAllBanned();
      assert.strictEqual(r2.ok, true);
      assert.strictEqual(guard.isKnownBanned(A), false);
      assert.strictEqual(guard.isKnownBanned(G), false);
      assert.strictEqual(guard.isKnownBanned(F), true);

      bannedIdsMissing = true;
      const r3 = await guard.refreshAllBanned();
      assert.strictEqual(r3.ok, false);
      assert.strictEqual(r3.missingSql, true);
      assert.strictEqual(guard.getStatus().sqlReady, false);
    });

    for (const t of tests) {
      await t.fn();
      console.log(`ok - ${t.name}`);
    }
    console.log(`\nBan guard server tests: ${tests.length} passed, 0 failed`);
  } finally {
    Date.now = realNow;
  }
}

run().then(() => {
  process.exit(0);
}).catch((err) => {
  console.error('FAILED:', err && err.stack ? err.stack : err);
  process.exit(1);
});
