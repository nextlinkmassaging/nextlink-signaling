'use strict';

/**
 * Offline unit tests for Vanish Mode server modules.
 * Run: node server/test-vanish.js
 * No network, no port binding, no Supabase/Firebase credentials needed.
 */

const assert = require('node:assert/strict');
const rules = require('./vanishRules');
const { createVanishSweeper, defaultStorageDeleter } = require('./vanishSessions');
const {
  buildMessageFcmData,
  isVanishMessage,
  vanishMessagePreview,
} = require('./notificationPayloads');

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

const U1 = '11111111-1111-4111-8111-111111111111';
const U2 = '22222222-2222-4222-8222-222222222222';
const S1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const S2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

// ---------------- rules ----------------

test('constants match SQL lifecycle (60s grace, 90s presence TTL, 10s sweep)', () => {
  assert.equal(rules.GRACE_MS, 60_000);
  assert.equal(rules.PRESENCE_TTL_MS, 90_000);
  assert.equal(rules.HEARTBEAT_INTERVAL_MS, 25_000);
  assert.equal(rules.SWEEP_INTERVAL_MS, 10_000);
  assert.equal(rules.MAX_STORAGE_BATCH, 100);
});

test('evaluateSession: active device keeps session active with no deadline', () => {
  const now = 50_000;
  const people = [{ user_id: U1, last_seen_at: now - 5_000, left_at: null }];
  const res = rules.evaluateSession({ status: 'active', endsAtMs: null, participants: people, nowMs: now });
  assert.deepEqual(res, { status: 'active', endsAtMs: null });
});

test('evaluateSession: zero active devices starts 60s grace', () => {
  const now = 100_000;
  const people = [{ user_id: U1, last_seen_at: 100_000, left_at: 100_000 }];
  const res = rules.evaluateSession({ status: 'active', endsAtMs: null, participants: people, nowMs: now });
  assert.deepEqual(res, { status: 'ending', endsAtMs: 160_000 });
});

test('evaluateSession: ending keeps earlier deadline and ends exactly at deadline', () => {
  const ending = rules.evaluateSession({
    status: 'ending',
    endsAtMs: 160_000,
    participants: [],
    nowMs: 120_000,
    graceMs: 60_000,
  });
  assert.deepEqual(ending, { status: 'ending', endsAtMs: 160_000 });
  const ended = rules.evaluateSession({
    status: 'ending',
    endsAtMs: 160_000,
    participants: [],
    nowMs: 160_000,
  });
  assert.deepEqual(ended, { status: 'ended', endsAtMs: 160_000 });
});

test('evaluateSession: stale heartbeat from crashed process (>90s) starts grace', () => {
  const now = 120_000;
  const people = [{ user_id: U1, last_seen_at: 0, left_at: null }];
  const res = rules.evaluateSession({ status: 'active', endsAtMs: null, participants: people, nowMs: now });
  assert.deepEqual(res, { status: 'ending', endsAtMs: 180_000 });
});

test('evaluateSession: partial group presence keeps session active', () => {
  const now = 10_000;
  const people = [
    { user_id: U1, last_seen_at: now - 1_000, left_at: null },
    { user_id: U2, last_seen_at: now - 95_000, left_at: null },
  ];
  const res = rules.evaluateSession({ status: 'active', endsAtMs: null, participants: people, nowMs: now });
  assert.equal(res.status, 'active');
  assert.equal(rules.activeUserIds(people, now).size, 1);
});

test('evaluateSession: ended never reactivates even with fresh participant', () => {
  const res = rules.evaluateSession({
    status: 'ended',
    endsAtMs: 1_000,
    participants: [{ user_id: U1, last_seen_at: 999_999, left_at: null }],
    nowMs: 2_000,
  });
  assert.equal(res.status, 'ended');
});

test('isDeviceActive handles future clock skew and parseable ISO timestamps', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  assert.equal(
    rules.isDeviceActive({ last_seen_at: '2026-01-01T00:00:30Z', left_at: null }, now),
    true
  );
  assert.equal(
    rules.isDeviceActive({ last_seen_at: '2025-12-31T23:58:00Z', left_at: null }, now),
    false
  );
  assert.equal(rules.isDeviceActive({ last_seen_at: '2026-01-01T00:00:00Z', left_at: '2026-01-01T00:00:00Z' }, now), false);
  assert.equal(rules.isDeviceActive(null, now), false);
});

// ---------------- storage refs ----------------

test('parseStorageRef extracts public media and private chat-files references', () => {
  assert.deepEqual(
    rules.parseStorageRef('https://x.supabase.co/storage/v1/object/public/media/conv-1/msg.mp4?t=1'),
    { bucket: 'media', path: 'conv-1/msg.mp4' }
  );
  assert.deepEqual(
    rules.parseStorageRef('storage://chat-files/conv-1/msg.pdf#page=2'),
    { bucket: 'chat-files', path: 'conv-1/msg.pdf' }
  );
  assert.deepEqual(
    rules.parseStorageRef('https://x.supabase.co/storage/v1/object/sign/chat-files/conv-1/msg.wav?token=abc'),
    { bucket: 'chat-files', path: 'conv-1/msg.wav' }
  );
});

test('parseStorageRef rejects unknown schemes, traversal, empty and unsafe paths', () => {
  assert.equal(rules.parseStorageRef(null), null);
  assert.equal(rules.parseStorageRef('file:///tmp/a.jpg'), null);
  assert.equal(rules.parseStorageRef('https://example.com/a.jpg'), null);
  assert.equal(rules.parseStorageRef('storage://chat-files/../secret'), null);
  assert.equal(rules.parseStorageRef('storage://chat-files/'), null);
  assert.equal(rules.parseStorageRef('storage://other-bucket/a.jpg'), null);
  assert.equal(rules.parseStorageRef('/storage/v1/object/public/media//double.jpg'), null);
  assert.equal(rules.parseStorageRef('storage://chat-files/conv\\..\\x.pdf'), null);
  assert.equal(rules.isSafeObjectPath('media/conv/a.jpg'), false);
  assert.equal(rules.isSafeObjectPath('conv/a.jpg'), true);
});

test('groupStorageObjects dedupes and ignores malformed rows or unknown buckets', () => {
  const rows = [
    { session_id: S1, bucket_id: 'media', object_path: 'conv/a.jpg' },
    { session_id: S1, bucket_id: 'media', object_path: 'conv/a.jpg' },
    { session_id: S1, bucket_id: 'chat-files', object_path: 'conv/b.pdf' },
    { session_id: S1, bucket_id: 'avatars', object_path: 'x/y.jpg' },
    { session_id: 'not-a-uuid', bucket_id: 'media', object_path: 'conv/c.jpg' },
    { session_id: S2, bucket_id: 'media', object_path: '../escape.jpg' },
    null,
  ];
  const grouped = rules.groupStorageObjects(rows);
  assert.equal(grouped.size, 1);
  assert.deepEqual(grouped.get(S1).get('media'), ['conv/a.jpg']);
  assert.deepEqual(grouped.get(S1).get('chat-files'), ['conv/b.pdf']);
});

test('chunk splits into bounded batches preserving order', () => {
  const out = rules.chunk([1, 2, 3, 4, 5], 2);
  assert.deepEqual(out, [[1, 2], [3, 4], [5]]);
  assert.deepEqual(rules.chunk([], 2), []);
});

// ---------------- sweeper ----------------

function fakeSupabase(sweepData, opts = {}) {
  const calls = [];
  const completions = [];
  let remaining = opts.remaining ?? 0;
  return {
    calls,
    completions,
    async rpcAsService(fn, body) {
      calls.push({ fn, body });
      if (fn === 'sweep_vanish_sessions') {
        if (opts.failSweep) return { ok: false, status: 500, data: null };
        return { ok: true, status: 200, data: sweepData };
      }
      if (fn === 'complete_vanish_cleanup') {
        completions.push(body);
        if (opts.failComplete) return { ok: false, status: 500, data: null };
        const data = typeof remaining === 'function' ? remaining(body) : { ok: true, remaining };
        return { ok: true, status: 200, data };
      }
      return { ok: false, status: 404, data: null };
    },
  };
}

test('sweeper deletes queued objects, confirms only deleted paths, and counts completion', async () => {
  const supabaseApi = fakeSupabase(
    {
      ok: true,
      ended_sessions: 1,
      pruned_sessions: 0,
      storage_objects: [
        { session_id: S1, bucket_id: 'media', object_path: 'conv/a.jpg' },
        { session_id: S1, bucket_id: 'chat-files', object_path: 'conv/b.pdf' },
      ],
    },
    { remaining: 0 }
  );
  const deletions = [];
  const deleter = {
    async deleteBucketObjects(bucket, paths) {
      deletions.push({ bucket, paths });
      return { ok: true, status: 200, deleted: paths };
    },
  };
  const sweeper = createVanishSweeper({ supabaseApi, deleter });
  const result = await sweeper.sweepOnce();

  assert.equal(result.ok, true);
  assert.equal(result.ended, 1);
  assert.equal(result.queued, 2);
  assert.equal(result.deleted, 2);
  assert.equal(result.failed, 0);
  assert.equal(result.completed, 1);
  assert.deepEqual(deletions, [
    { bucket: 'media', paths: ['conv/a.jpg'] },
    { bucket: 'chat-files', paths: ['conv/b.pdf'] },
  ]);
  assert.equal(supabaseApi.calls[0].fn, 'sweep_vanish_sessions');
  assert.deepEqual(supabaseApi.completions, [
    { p_session: S1, p_bucket_id: 'media', p_paths: ['conv/a.jpg'] },
    { p_session: S1, p_bucket_id: 'chat-files', p_paths: ['conv/b.pdf'] },
  ]);
});

test('sweeper failure to delete storage does not mark cleanup complete', async () => {
  const supabaseApi = fakeSupabase(
    { storage_objects: [{ session_id: S1, bucket_id: 'media', object_path: 'conv/a.jpg' }] },
    { remaining: 1 }
  );
  const deleter = {
    async deleteBucketObjects() {
      return { ok: false, status: 500, error: 'storage_500', deleted: [] };
    },
  };
  const sweeper = createVanishSweeper({ supabaseApi, deleter });
  const result = await sweeper.sweepOnce();

  assert.equal(result.ok, true);
  assert.equal(result.deleted, 0);
  assert.equal(result.failed, 1);
  assert.equal(result.completed, 0);
  assert.equal(supabaseApi.completions.length, 0);
});

test('sweeper chunks large queues and stops completing when objects remain', async () => {
  const rows = [];
  for (let i = 0; i < 5; i += 1) {
    rows.push({ session_id: S1, bucket_id: 'media', object_path: `conv/${i}.jpg` });
  }
  let deletedSoFar = 0;
  const supabaseApi = fakeSupabase(
    { storage_objects: rows },
    // Simulate a sixth queued object that this sweep never saw: cleanup must stay incomplete.
    { remaining: (body) => ({ ok: true, remaining: 6 - (deletedSoFar += body.p_paths.length) }) }
  );
  const batches = [];
  const deleter = {
    async deleteBucketObjects(bucket, paths) {
      batches.push(paths.slice());
      return { ok: true, status: 200, deleted: paths };
    },
  };
  const sweeper = createVanishSweeper({ supabaseApi, deleter, batchSize: 2 });
  const result = await sweeper.sweepOnce();

  assert.deepEqual(batches, [['conv/0.jpg', 'conv/1.jpg'], ['conv/2.jpg', 'conv/3.jpg'], ['conv/4.jpg']]);
  assert.equal(result.deleted, 5);
  assert.equal(result.completed, 0);
  assert.equal(supabaseApi.completions.length, 3);
});

test('sweeper surfaces RPC failure without touching storage', async () => {
  const supabaseApi = fakeSupabase({}, { failSweep: true });
  let deletedCalls = 0;
  const deleter = {
    async deleteBucketObjects() {
      deletedCalls += 1;
      return { ok: true, deleted: [] };
    },
  };
  const sweeper = createVanishSweeper({ supabaseApi, deleter });
  const result = await sweeper.sweepOnce();
  assert.equal(result.ok, false);
  assert.equal(result.skipped, 'rpc_failed');
  assert.equal(result.status, 500);
  assert.equal(deletedCalls, 0);
});

test('sweeper skips overlapping runs while one sweep is in flight', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const supabaseApi = fakeSupabase({ storage_objects: [] });
  const original = supabaseApi.rpcAsService.bind(supabaseApi);
  let calls = 0;
  supabaseApi.rpcAsService = async (fn, body) => {
    calls += 1;
    await gate;
    return original(fn, body);
  };
  const sweeper = createVanishSweeper({ supabaseApi, deleter: { async deleteBucketObjects() { return { ok: true, deleted: [] }; } } });
  const first = sweeper.sweepOnce();
  const second = await sweeper.sweepOnce();
  assert.deepEqual(second, { ok: false, skipped: 'in_flight' });
  release();
  const done = await first;
  assert.equal(done.ok, true);
  assert.equal(calls, 1);
});

test('defaultStorageDeleter calls Storage API DELETE with prefixes body and service token', async () => {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init });
    return { ok: true, status: 200, json: async () => [] };
  };
  const supabaseApi = {
    SUPABASE_URL: 'https://example.supabase.co',
    SUPABASE_KEY: 'anon-key',
    serviceToken: () => 'service-jwt',
  };
  const deleter = defaultStorageDeleter({ supabaseApi, fetchImpl });
  const res = await deleter.deleteBucketObjects('media', ['conv/a.jpg', '../bad.jpg']);

  assert.equal(res.ok, true);
  assert.deepEqual(res.deleted, ['conv/a.jpg']);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, 'https://example.supabase.co/storage/v1/object/media');
  assert.equal(requests[0].init.method, 'DELETE');
  assert.equal(requests[0].init.headers.Authorization, 'Bearer service-jwt');
  assert.equal(requests[0].init.headers.apikey, 'anon-key');
  assert.deepEqual(JSON.parse(requests[0].init.body), { prefixes: ['conv/a.jpg'] });
});

test('defaultStorageDeleter handles 404 as already deleted and 500 as failure', async () => {
  const supabaseApi = {
    SUPABASE_URL: 'https://example.supabase.co',
    SUPABASE_KEY: 'anon-key',
    serviceToken: () => 'service-jwt',
  };
  const notFound = defaultStorageDeleter({
    supabaseApi,
    fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
  });
  const r404 = await notFound.deleteBucketObjects('chat-files', ['conv/a.pdf']);
  assert.equal(r404.ok, true);
  assert.deepEqual(r404.deleted, ['conv/a.pdf']);

  const failing = defaultStorageDeleter({
    supabaseApi,
    fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({}) }),
  });
  const r500 = await failing.deleteBucketObjects('chat-files', ['conv/a.pdf']);
  assert.equal(r500.ok, false);
  assert.equal(r500.status, 500);
});

test('defaultStorageDeleter rejects unknown bucket and missing service token', async () => {
  const noToken = defaultStorageDeleter({
    supabaseApi: {
      SUPABASE_URL: 'https://example.supabase.co',
      SUPABASE_KEY: 'anon-key',
      serviceToken: () => null,
    },
    fetchImpl: async () => { throw new Error('must not fetch'); },
  });
  const r1 = await noToken.deleteBucketObjects('avatars', ['conv/a.jpg']);
  assert.equal(r1.ok, false);
  assert.equal(r1.error, 'invalid_bucket');
  const r2 = await noToken.deleteBucketObjects('media', ['conv/a.jpg']);
  assert.equal(r2.ok, false);
  assert.equal(r2.error, 'no_service_token');
});

// ---------------- notification payloads ----------------

test('vanish FCM data never exposes content and flags vanish for the Android parser', () => {
  const data = buildMessageFcmData({
    message: {
      id: 'm1',
      conversation_id: 'c1',
      sender_id: U1,
      type: 'text',
      content: 'secret bank code 1234',
      is_vanish: true,
      created_at: '2026-01-01T00:00:00Z',
    },
    senderProfile: { full_name: 'Rafi', username: 'rafi', avatar_url: 'https://x/a.jpg' },
    isGroup: false,
  });
  assert.equal(data.vanish, 'true');
  assert.equal(data.body, 'Rafi sent a disappearing message');
  assert.equal(data.body.includes('secret'), false);
  assert.equal(data.body.includes('1234'), false);
  assert.equal(isVanishMessage({ is_vanish: true }), true);
  assert.equal(isVanishMessage({ is_vanish: 'true' }), true);
  assert.equal(vanishMessagePreview(null), 'Next Link sent a disappearing message');
});

test('normal message FCM data stays unchanged (no vanish key, real preview)', () => {
  const data = buildMessageFcmData({
    message: {
      id: 'm1',
      conversation_id: 'c1',
      sender_id: U1,
      type: 'text',
      content: 'hello there',
      is_vanish: false,
    },
    senderProfile: { username: 'rafi' },
    isGroup: false,
  });
  assert.equal('vanish' in data, false);
  assert.equal(data.body, 'hello there');
});

test('vanish image/video/file captions are not leaked in preview', () => {
  for (const type of ['image', 'video', 'file', 'voice']) {
    const data = buildMessageFcmData({
      message: {
        id: 'm1',
        conversation_id: 'c1',
        sender_id: U1,
        type,
        content: 'private-caption.pdf',
        file_name: 'private-caption.pdf',
        is_vanish: true,
      },
      senderProfile: { username: 'rafi' },
      isGroup: true,
      groupName: 'Family',
    });
    assert.equal(data.vanish, 'true');
    assert.equal(data.body, 'rafi sent a disappearing message');
    assert.equal(data.body.includes('private'), false);
  }
});

(async () => {
  let passed = 0;
  const failures = [];
  for (const { name, fn } of tests) {
    try {
      await fn();
      passed += 1;
      console.log(`ok - ${name}`);
    } catch (err) {
      failures.push({ name, err });
      console.error(`FAIL - ${name}`);
    }
  }
  console.log(`\n${passed}/${tests.length} passed`);
  if (failures.length) {
    for (const f of failures) {
      console.error(`\n${f.name}\n${f.err && f.err.stack ? f.err.stack : f.err}`);
    }
    process.exitCode = 1;
  }
})();
