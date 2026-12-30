'use strict';

const assert = require('assert');
const privacy = require('./callPrivacy');
const { createIceServerApi } = require('./iceServers');
const { CallSessionRegistry } = require('./callSessions');

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log('ok -', name);
  } catch (err) {
    console.error('FAIL -', name);
    throw err;
  }
}

function fakeRes() {
  return {
    statusCode: 0,
    headers: {},
    body: null,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
  };
}

(async () => {
  await test('scrubLogLine redacts tokens, IPs, SDP attributes and URL queries', () => {
    const raw = 'Authorization: Bearer abc.def.ghi candidate 192.168.1.25 ' +
      'a=candidate:1 1 udp 2122260223 10.0.0.9 54321 typ host ' +
      'a=fingerprint:sha-256 AA:BB ice-pwd:hunter2 ' +
      'turn:turn.example.com:3478?transport=udp&user=x&pass=y token=zzz';
    const out = privacy.scrubLogLine(raw);
    assert.ok(!out.includes('abc.def.ghi'));
    assert.ok(!out.includes('192.168.1.25'));
    assert.ok(!out.includes('10.0.0.9'));
    assert.ok(!out.includes('AA:BB'));
    assert.ok(!out.includes('hunter2'));
    assert.ok(!out.includes('pass=y'));
    assert.ok(out.includes('<redacted>'));
  });

  await test('scrubLogLine masks IPv6 and bounds length', () => {
    const out = privacy.scrubLogLine('peer fe80::1ff:fe23:4567:890a connected ' + 'x'.repeat(2000));
    assert.ok(out.includes('<ip6>'));
    assert.ok(!out.includes('fe80::1ff'));
    assert.ok(out.length <= 513);
  });

  await test('sanitizeLogArg keeps primitives, scrubs strings, hides objects', () => {
    assert.strictEqual(privacy.sanitizeLogArg('ok'), 'ok');
    assert.strictEqual(privacy.sanitizeLogArg(42), 42);
    assert.strictEqual(privacy.sanitizeLogArg(true), true);
    assert.strictEqual(privacy.sanitizeLogArg(null), null);
    assert.strictEqual(privacy.sanitizeLogArg({ sdp: 'secret' }), '[object]');
    assert.strictEqual(privacy.sanitizeLogArg(new Error('token=abc at 10.1.2.3')), 'Error: token=<redacted> at <ip>');
  });

  await test('sdp and ICE summaries never expose payloads', () => {
    assert.ok(privacy.sdpLogSummary('v=0 secret-sdp').includes('redacted'));
    assert.ok(!privacy.sdpLogSummary('v=0 secret-sdp').includes('secret'));
    const ice = privacy.iceLogSummary('candidate:1 1 udp 1 10.0.0.7 5000 typ srflx raddr 0.0.0.0');
    assert.strictEqual(ice, 'ice=<redacted typ=srflx>');
    assert.strictEqual(privacy.iceLogSummary(null), 'ice=<none>');
  });

  await test('orphan scheduler waits for grace, cancels on reconnect, ignores idle users', () => {
    const registry = new CallSessionRegistry();
    registry.createOrGet({ callId: 'call-1', from: 'a', to: 'b', callType: 'audio' });
    const timers = new Map();
    let nextId = 1;
    const cleared = [];
    const scheduled = [];
    let orphanCalls = [];
    const scheduler = privacy.createOrphanScheduler({
      registry,
      graceMs: 15_000,
      onOrphan(userId, active) { orphanCalls.push({ userId, ids: active.map((s) => s.callId) }); },
      setTimer(fn, ms) { const id = nextId++; timers.set(id, { fn, ms }); scheduled.push(ms); return id; },
      clearTimer(id) { cleared.push(id); timers.delete(id); },
    });

    assert.strictEqual(scheduler.schedule('b'), true);
    assert.strictEqual(scheduler.schedule('b'), false, 'duplicate schedule ignored');
    assert.strictEqual(scheduled[0], 15_000);
    assert.strictEqual(scheduler.cancel('b'), true);
    assert.strictEqual(timers.size, 0);

    assert.strictEqual(scheduler.schedule('stranger'), false, 'no active session => no timer');

    assert.strictEqual(scheduler.schedule('a'), true);
    const [timerId, timer] = Array.from(timers.entries())[0];
    timers.delete(timerId);
    timer.fn();
    assert.deepStrictEqual(orphanCalls, [{ userId: 'a', ids: ['call-1'] }]);

    registry.close('call-1', 'a', 'end');
    assert.strictEqual(scheduler.schedule('a'), false, 'closed session => no timer');
  });

  await test('ice-servers returns STUN-only config when TURN env is absent', async () => {
    const api = createIceServerApi({ env: {} });
    const config = api.getConfig();
    assert.strictEqual(config.turnAvailable, false);
    assert.strictEqual(config.iceServers.length, 1);
    assert.ok(config.iceServers[0].urls.every((u) => u.startsWith('stun:')));
    assert.strictEqual(config.iceServers[0].username, undefined);
  });

  await test('ice-servers includes TURN only with URL + username + credential', () => {
    const good = createIceServerApi({
      env: {
        TURN_URLS: 'turn:turn.example.com:3478?transport=udp, turns:turn.example.com:5349',
        TURN_USERNAME: 'u1',
        TURN_CREDENTIAL: 'p1',
      },
      cacheTtlMs: 300_000,
    });
    const cfg = good.getConfig();
    assert.strictEqual(cfg.turnAvailable, true);
    assert.strictEqual(cfg.iceServers.length, 2);
    assert.deepStrictEqual(cfg.iceServers[1].urls, [
      'turn:turn.example.com:3478?transport=udp',
      'turns:turn.example.com:5349',
    ]);
    assert.strictEqual(cfg.iceServers[1].username, 'u1');
    assert.strictEqual(cfg.ttlSeconds, 300);

    const missingCred = createIceServerApi({
      env: { TURN_URLS: 'turn:turn.example.com:3478', TURN_USERNAME: 'u1' },
    });
    assert.strictEqual(missingCred.getConfig().turnAvailable, false);

    const injected = createIceServerApi({
      env: { TURN_URLS: 'http://evil,stun:ok.example.com:3478,ftp:x', TURN_USERNAME: 'u\nforged', TURN_CREDENTIAL: 'p' },
    });
    const cfg3 = injected.getConfig();
    assert.strictEqual(cfg3.turnAvailable, false);
    assert.ok(cfg3.iceServers[0].urls.includes('stun:ok.example.com:3478'));
    assert.ok(!cfg3.iceServers[0].urls.some((u) => u.includes('evil')));

    const sanitized = createIceServerApi({
      env: { TURN_URLS: 'turn:bad\nhost,turn:ok.example.com:3478', TURN_USERNAME: 'u', TURN_CREDENTIAL: 'p' },
    });
    const cfg4 = sanitized.getConfig();
    assert.strictEqual(cfg4.turnAvailable, true);
    assert.ok(cfg4.iceServers[1].urls.every((u) => !/[\s]/.test(u)), 'no whitespace survives in URLs');
    assert.ok(!JSON.stringify(cfg4).includes('\n'));
  });

  await test('ice-servers caches config and route requires auth + GET', async () => {
    let now = 1000;
    const seen = [];
    const api = createIceServerApi({
      env: { TURN_USERNAME: 'user', TURN_CREDENTIAL: 'cred', TURN_URLS: 'turn:t.example.com:3478' },
      nowFn: () => now,
      logger: (...args) => seen.push(args.join(' ')),
    });
    const sendJson = (res, status, body) => { res.statusCode = status; res.body = body; };

    const anonymous = fakeRes();
    const handledAnon = await api.handleHttp(
      { method: 'GET', headers: {} },
      anonymous,
      '/ice-servers',
      { sendJson, requireAuthUser: () => null }
    );
    assert.strictEqual(handledAnon, true);

    const getRes = fakeRes();
    await api.handleHttp(
      { method: 'GET', headers: {} },
      getRes,
      '/ice-servers',
      { sendJson, requireAuthUser: () => ({ userId: 'u1', rawJwt: 'jwt' }) }
    );
    assert.strictEqual(getRes.statusCode, 200);
    assert.strictEqual(getRes.body.ok, true);
    assert.strictEqual(getRes.body.turnAvailable, true);
    assert.strictEqual(getRes.body.iceServers.length, 2);
    assert.strictEqual(getRes.headers['cache-control'], 'private, max-age=60');
    assert.ok(seen.every((line) => !line.includes('cred') && !line.includes('jwt')),
      'credentials must never be logged');

    const second = fakeRes();
    await api.handleHttp(
      { method: 'GET', headers: {} },
      second,
      '/ice-servers',
      { sendJson, requireAuthUser: () => ({ userId: 'u1', rawJwt: 'jwt' }) }
    );
    assert.strictEqual(seen.length, 1, 'cached within TTL');
    now += 300_001;
    api.getConfig();
    assert.strictEqual(seen.length, 2);

    const post = fakeRes();
    await api.handleHttp(
      { method: 'POST', headers: {} },
      post,
      '/ice-servers',
      { sendJson, requireAuthUser: () => ({ userId: 'u1', rawJwt: 'jwt' }) }
    );
    assert.strictEqual(post.statusCode, 405);
    assert.strictEqual(post.headers.allow, 'GET');
  });

  await test('findActiveSessionsForUser returns only live sessions touching the user', () => {
    const registry = new CallSessionRegistry();
    registry.createOrGet({ callId: 'live-1', from: 'a', to: 'b', callType: 'audio' });
    registry.createOrGet({ callId: 'live-2', from: 'c', to: 'd', callType: 'video' });
    const found = privacy.findActiveSessionsForUser(registry, 'a');
    assert.deepStrictEqual(found.map((s) => s.callId), ['live-1']);
    assert.deepStrictEqual(privacy.findActiveSessionsForUser(registry, ''), []);
  });

  await test('severity: scrubber leaves ordinary ids/status lines readable', () => {
    const out = privacy.scrubLogLine('ws close end call_123 changed true');
    assert.strictEqual(out, 'ws close end call_123 changed true');
  });

  console.log(`\nCall privacy server tests: ${passed} passed, 0 failed`);
})().catch((err) => {
  console.error((err && err.stack) || err);
  process.exit(1);
});
