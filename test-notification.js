'use strict';

/**
 * Offline unit tests for Notification Fix server modules.
 * Run: node server/test-notification.js
 * No network, no port binding, no Firebase credentials needed.
 */

const assert = require('node:assert/strict');
const { CallSessionRegistry, cleanId } = require('./callSessions');
const {
  GROUP_META_PREFIX,
  MAX_INLINE_SDP_BYTES,
  isMetaOrSilentMessage,
  messagePreview,
  buildMessageFcmData,
  buildCallOfferFcmData,
  buildCallEventFcmData,
  ttlSecondsUntil,
  cleanDisplayName,
  parseGroupMetaContent,
} = require('./notificationPayloads');
const { createNotificationFanout, withTimeout } = require('./notificationFanout');
const pushRules = require('./pushRules');
const { isMissedFlag } = require('./notificationPayloads');

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

const U1 = '11111111-1111-4111-8111-111111111111';
const U2 = '22222222-2222-4222-8222-222222222222';
const U3 = '33333333-3333-4333-8333-333333333333';
const CID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const MID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

// ---------------- CallSessionRegistry ----------------

test('cleanId accepts safe ids and rejects traversal/oversize/non-strings', () => {
  assert.equal(cleanId('call_123-ABC'), 'call_123-ABC');
  assert.equal(cleanId('../../etc'), '');
  assert.equal(cleanId('a b'), '');
  assert.equal(cleanId('x'.repeat(200)), '');
  assert.equal(cleanId(null), '');
  assert.equal(cleanId(123), '');
});

test('createOrGet validates participants and rejects self-call or foreign spoof', () => {
  let now = 1_000_000;
  const reg = new CallSessionRegistry({ now: () => now });
  assert.equal(reg.createOrGet({ callId: 'c1', from: U1, to: U1 }).ok, false);
  assert.equal(reg.createOrGet({ callId: 'c1', from: U1, to: '' }).error, 'invalid_call');

  const r = reg.createOrGet({ callId: 'c1', from: U1, to: U2, callType: 'video', offerSdp: 'v=0 sdp' });
  assert.equal(r.ok, true);
  assert.equal(r.created, true);
  assert.equal(r.session.state, 'ringing');
  assert.equal(r.session.offerId, 'c1');
  assert.equal(r.session.expiresAt, now + 45_000);

  const again = reg.createOrGet({ callId: 'c1', from: U1, to: U2, offerSdp: 'v=0 updated' });
  assert.equal(again.ok, true);
  assert.equal(again.created, false);
  assert.equal(again.session.offerSdp, 'v=0 updated');

  const spoof = reg.createOrGet({ callId: 'c1', from: U3, to: U2 });
  assert.equal(spoof.ok, false);
  assert.equal(spoof.code, 403);
});

test('accept enforces callee-only, same-device idempotency, other-device 409, expired 410', () => {
  let now = 2_000_000;
  const reg = new CallSessionRegistry({ now: () => now, ttlMs: 30_000 });
  reg.createOrGet({ callId: 'call-a', from: U1, to: U2 });

  assert.equal(reg.accept('call-a', U3, 'dev3').code, 403); // stranger
  assert.equal(reg.accept('call-a', U1, 'dev1').code, 403); // caller cannot accept own call

  const ok = reg.accept('call-a', U2, 'dev2');
  assert.equal(ok.ok, true);
  assert.equal(ok.alreadyAccepted, false);
  assert.equal(ok.session.state, 'answered');
  assert.equal(ok.session.answeredByDevice, 'dev2');

  const sameDevice = reg.accept('call-a', U2, 'dev2');
  assert.equal(sameDevice.ok, true);
  assert.equal(sameDevice.alreadyAccepted, true);

  const otherDevice = reg.accept('call-a', U2, 'tablet');
  assert.equal(otherDevice.ok, false);
  assert.equal(otherDevice.code, 409);
  assert.equal(otherDevice.error, 'already_answered');

  reg.createOrGet({ callId: 'call-exp', from: U1, to: U2 });
  now += 31_000;
  const late = reg.accept('call-exp', U2, 'dev2');
  assert.equal(late.ok, false);
  assert.equal(late.code, 410);
  assert.equal(late.error, 'expired');
});

test('close enforces participant check, terminal idempotency, and SDP wipe', () => {
  let now = 3_000_000;
  const reg = new CallSessionRegistry({ now: () => now });
  reg.createOrGet({ callId: 'close-1', from: U1, to: U2, offerSdp: 'SECRET_SDP' });

  assert.equal(reg.close('close-1', U3, 'end').code, 403);

  const cancelled = reg.close('close-1', U1, 'end');
  assert.equal(cancelled.ok, true);
  assert.equal(cancelled.changed, true);
  assert.equal(cancelled.session.state, 'cancelled');
  assert.equal(cancelled.session.reason, 'caller_cancelled');
  assert.equal(cancelled.session.offerSdp, null);

  const dup = reg.close('close-1', U1, 'end');
  assert.equal(dup.ok, true);
  assert.equal(dup.changed, false);

  reg.createOrGet({ callId: 'rej-1', from: U1, to: U2 });
  const rej = reg.close('rej-1', U2, 'reject');
  assert.equal(rej.session.state, 'declined');
  assert.equal(rej.session.reason, 'rejected');

  reg.createOrGet({ callId: 'ans-1', from: U1, to: U2 });
  reg.accept('ans-1', U2, 'd1');
  const end = reg.close('ans-1', U2, 'end');
  assert.equal(end.previousState, 'answered');
  assert.equal(end.session.state, 'ended');
  assert.equal(end.session.reason, 'ended');
});

test('lazy expiry is still emitted once by sweepExpired and never pruned unnotified', () => {
  let now = 10_000;
  const reg = new CallSessionRegistry({ now: () => now, ttlMs: 45_000, retentionMs: 1_000 });
  reg.createOrGet({ callId: 'exp-1', from: U1, to: U2, offerSdp: 'SDP' });
  assert.deepEqual(reg.sweepExpired(now).length, 0);

  // Jump past expiry AND past retention window before any sweep ran (lazy expire).
  now += 45_000 + 60_000;
  const s = reg.get('exp-1'); // lazy transition via get()
  assert.equal(s.state, 'expired');
  assert.equal(s.offerSdp, null);

  const swept = reg.sweepExpired(now);
  assert.equal(swept.length, 1);
  assert.equal(swept[0].callId, 'exp-1');
  assert.equal(reg.sweepExpired(now).length, 0); // exactly once
});

test('answered stale sessions end with stale_timeout and clear SDP after 5 min', () => {
  let now = 500_000;
  const reg = new CallSessionRegistry({
    now: () => now,
    answeredMaxAgeMs: 10_000,
  });
  reg.createOrGet({ callId: 'stale-1', from: U1, to: U2, offerSdp: 'SDP' });
  reg.accept('stale-1', U2, 'd1');

  now += 301_000; // > 5 min -> SDP wiped via another prune-triggering call
  reg.createOrGet({ callId: 'trigger', from: U1, to: U3 });
  assert.equal(reg.get('stale-1').offerSdp, null);

  now += 10_001;
  reg._prune(now);
  const s = reg.get('stale-1');
  assert.equal(s.state, 'ended');
  assert.equal(s.reason, 'stale_timeout');
});

test('restoreRinging bounds expiresAt and findActiveBetween finds live pairs only', () => {
  let now = 1_000_000;
  const reg = new CallSessionRegistry({ now: () => now, ttlMs: 45_000 });
  assert.equal(
    reg.restoreRinging({ callId: 'r1', from: U1, to: U2, expiresAt: now - 1 }),
    null
  );
  assert.equal(
    reg.restoreRinging({ callId: 'r1', from: U1, to: U2, expiresAt: now + 120_000 }),
    null
  );
  const r = reg.restoreRinging({ callId: 'r1', from: U1, to: U2, expiresAt: now + 40_000 });
  assert.ok(r);
  assert.equal(r.state, 'ringing');
  assert.equal(reg.findActiveBetween(U2, U1).callId, 'r1');
  reg.close('r1', U1, 'end');
  assert.equal(reg.findActiveBetween(U1, U2), null);
});

// ---------------- notificationPayloads ----------------

test('messagePreview maps media/file/voice and never leaks storage:// refs', () => {
  assert.equal(messagePreview({ type: 'text', content: 'Hello  world' }), 'Hello world');
  assert.equal(messagePreview({ type: 'image', content: '' }), 'Photo');
  assert.equal(messagePreview({ type: 'image', content: 'Beach' }), 'Photo: Beach');
  assert.equal(messagePreview({ type: 'image', content: 'https://x/y.jpg' }), 'Photo');
  assert.equal(messagePreview({ type: 'video', content: 'storage://chat-files/a/b.mp4' }), 'Video');
  assert.equal(messagePreview({ type: 'voice', content: 'https://x/v.ogg' }), 'Voice message');
  assert.equal(messagePreview({ type: 'audio' }), 'Audio');
  assert.equal(messagePreview({ type: 'file', file_name: 'report.pdf' }), 'File: report.pdf');
  assert.equal(messagePreview({ type: 'file' }), 'File');

  const long = 'a'.repeat(300);
  const p = messagePreview({ type: 'text', content: long });
  assert.ok(p.length <= 180);
  assert.ok(p.endsWith('…'));
});

test('isMetaOrSilentMessage filters group/story/deleted system messages', () => {
  assert.equal(isMetaOrSilentMessage({ content: GROUP_META_PREFIX + '{"name":"G"}' }), true);
  assert.equal(isMetaOrSilentMessage({ content: '__nextlink_story_meta__:{}' }), true);
  assert.equal(isMetaOrSilentMessage({ media_url: '__nextlink_story_view__:123' }), true);
  assert.equal(isMetaOrSilentMessage({ content: '__nextlink_story_text__ hello' }), true);
  assert.equal(isMetaOrSilentMessage({ content: 'hi', deleted_for_everyone: true }), true);
  assert.equal(isMetaOrSilentMessage({ type: 'text', content: 'real message' }), false);
});

test('buildMessageFcmData carries avatars, group title/avatar, string flags', () => {
  const data = buildMessageFcmData({
    message: { id: MID, conversation_id: CID, sender_id: U1, type: 'text', content: 'Hi', created_at: '2026-12-30T00:00:00Z' },
    senderProfile: { username: 'rahim', full_name: 'Rahim Uddin', avatar_url: 'https://cdn/a.png' },
    isGroup: true,
    groupName: 'Dev Team',
    groupAvatar: 'https://cdn/g.png',
  });
  assert.equal(data.type, 'message');
  assert.equal(data.senderName, 'Rahim Uddin');
  assert.equal(data.senderAvatar, 'https://cdn/a.png');
  assert.equal(data.isGroup, 'true');
  assert.equal(data.groupName, 'Dev Team');
  assert.equal(data.groupAvatar, 'https://cdn/g.png');
  assert.equal(data.messageId, MID);
  assert.equal(data.conversationId, CID);
  assert.equal(data.sentAt, String(Date.parse('2026-12-30T00:00:00Z')));
  assert.equal(cleanDisplayName({ username: 'u', full_name: '' }, 'Fallback'), 'u');
});

test('buildCallOfferFcmData inlines small SDP and drops large SDP keeping FCM size safe', () => {
  const session = {
    callId: 'call-xyz',
    offerId: 'call-xyz',
    from: U1,
    to: U2,
    callType: 'video',
    createdAt: 12345,
    expiresAt: 57845,
    offerSdp: 'v=0\n' + 'a'.repeat(2000),
  };
  const small = buildCallOfferFcmData({ session, callerProfile: { full_name: 'Caller', avatar_url: 'https://a' } });
  assert.equal(typeof small.offerSdp, 'string');
  assert.ok(Buffer.byteLength(JSON.stringify(small), 'utf8') < 3200);
  assert.equal(small.callerId, U1);
  assert.equal(small.offerId, 'call-xyz');

  session.offerSdp = 'v=0\n' + 'a'.repeat(MAX_INLINE_SDP_BYTES + 1);
  const large = buildCallOfferFcmData({ session, callerProfile: { username: 'caller2' } });
  assert.equal(large.offerSdp, undefined);
  assert.equal(large.offerId, 'call-xyz'); // fetch-by-offerId still works
  assert.ok(Buffer.byteLength(JSON.stringify(large), 'utf8') < 3400);
});

test('buildCallEventFcmData keeps original callerId and recipient peerId', () => {
  const s = { callId: 'c9', offerId: 'c9', from: U1, to: U2, callType: 'audio', expiresAt: 999999 };
  const missedToCallee = buildCallEventFcmData('call_end', s, {
    missed: true,
    reason: 'caller_cancelled',
    peerId: U1,
    callerName: 'Caller',
  }, 5000);
  assert.equal(missedToCallee.callerId, U1);
  assert.equal(missedToCallee.peerId, U1);
  assert.equal(missedToCallee.missed, 'true');
  assert.equal(missedToCallee.reason, 'caller_cancelled');
  assert.equal(missedToCallee.sentAt, '5000');

  const rejectedToCaller = buildCallEventFcmData('call_rejected', s, {
    missed: false,
    peerId: U2,
  }, 6000);
  assert.equal(rejectedToCaller.callerId, U1); // original caller always in callerId
  assert.equal(rejectedToCaller.peerId, U2);
  assert.equal(rejectedToCaller.missed, 'false');

  assert.equal(ttlSecondsUntil(10_000, 9_000, 45, 1), '1s');
  assert.equal(ttlSecondsUntil(60_000, 10_000, 45, 1), '45s');
  assert.equal(ttlSecondsUntil(25_000, 10_000, 45, 1), '15s');

  assert.deepEqual(parseGroupMetaContent(GROUP_META_PREFIX + '{"name":"Friends","photoUrl":"https://p"}'), {
    name: 'Friends',
    photoUrl: 'https://p',
  });
  assert.equal(parseGroupMetaContent('not meta'), null);
});

// ---------------- notificationFanout ----------------

function makeFakeDeps(overrides = {}) {
  const sent = [];
  const deleted = [];
  const tokenMap = overrides.tokenMap || new Map([
    [U1, ['tok_u1_phone', 'tok_u1_tablet']],
    [U2, ['tok_u2_phone']],
    [U3, ['tok_u3_phone']],
  ]);
  const firebaseApi = {
    async sendData(token, data, options) {
      sent.push({ token, data, options });
      if (overrides.invalidTokens && overrides.invalidTokens.has(token)) {
        return { ok: false, unregistered: true };
      }
      return { ok: true };
    },
  };
  const supabaseApi = {
    async getFcmTokensMany(ids) {
      const m = new Map();
      for (const id of ids) m.set(id, tokenMap.get(id) || []);
      return m;
    },
    async deleteInvalidToken(token) {
      deleted.push(token);
    },
  };
  let nowMs = overrides.nowMs || 1_000_000;
  const fanout = createNotificationFanout({ firebaseApi, supabaseApi, now: () => nowMs });
  return { fanout, sent, deleted, setNow: (v) => { nowMs = v; } };
}

test('fanout notifyMessage skips sender and blockers, uses per-message collapse keys, prunes dead tokens', async () => {
  const { fanout, sent, deleted } = makeFakeDeps({
    invalidTokens: new Set(['tok_u2_phone']),
  });
  const r1 = await fanout.notifyMessage({
    message: { id: MID, conversation_id: CID, sender_id: U1, type: 'text', content: 'First' },
    participantIds: [U1, U2, U3],
    blockedIds: new Set([U3]),
    senderProfile: { full_name: 'Sender' },
  });
  assert.equal(r1.recipients, 1); // only U2 (U1 sender skipped, U3 blocked skipped)
  assert.equal(sent.length, 1);
  assert.equal(sent[0].token, 'tok_u2_phone');
  assert.equal(sent[0].options.collapseKey, `msg_${MID}`);
  assert.equal(sent[0].options.ttl, '3600s');
  assert.deepEqual(deleted, ['tok_u2_phone']); // dead token cleaned individually

  sent.length = 0;
  await fanout.notifyMessage({
    message: { id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', conversation_id: CID, sender_id: U1, type: 'text', content: 'Second' },
    participantIds: [U2],
    blockedIds: new Set(),
    senderProfile: {},
  });
  assert.equal(sent[0].options.collapseKey, 'msg_cccccccc-cccc-4ccc-8ccc-cccccccccccc');
  assert.notEqual(sent[0].data.body, 'First'); // distinct message body, not collapsed

  const empty = await fanout.notifyMessage({
    message: { id: MID, conversation_id: CID, sender_id: U1, type: 'text', content: 'Solo' },
    participantIds: [U1],
  });
  assert.equal(empty.skipped, 'no_recipients');
});

test('fanout multi-token per user delivers to ALL devices of a recipient', async () => {
  const { fanout, sent } = makeFakeDeps();
  await fanout.sendToUsers([U1], { type: 'test' }, { ttl: '60s' });
  assert.deepEqual(sent.map((s) => s.token).sort(), ['tok_u1_phone', 'tok_u1_tablet']);
});

test('fanout sendCallOfferPush targets callee with offer collapse key and bounded TTL', async () => {
  const { fanout, sent, setNow } = makeFakeDeps({ nowMs: 1_000_000 });
  const session = {
    callId: 'offer-call-1',
    offerId: 'offer-call-1',
    from: U1,
    to: U2,
    callType: 'audio',
    createdAt: 999_000,
    expiresAt: 1_030_000, // 30s left
    offerSdp: 'v=0 tiny',
  };
  await fanout.sendCallOfferPush({
    session,
    callerProfile: { full_name: 'Alice', avatar_url: 'https://av' },
  });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].token, 'tok_u2_phone');
  assert.equal(sent[0].data.type, 'call');
  assert.equal(sent[0].data.callerName, 'Alice');
  assert.equal(sent[0].data.callerAvatar, 'https://av');
  assert.equal(sent[0].data.offerSdp, 'v=0 tiny');
  assert.equal(sent[0].data.expiresAt, '1030000');
  assert.equal(sent[0].options.ttl, '30s');
  assert.equal(sent[0].options.collapseKey, 'offer_offer-call-1');

  setNow(1_000_000);
  sent.length = 0;
  session.expiresAt = 1_045_000;
  await fanout.sendCallOfferPush({ session, callerProfile: {} });
  assert.equal(sent[0].options.ttl, '45s');
});

test('fanout sendCallEvent picks TTLs by event kind and missed flag', async () => {
  const { fanout, sent } = makeFakeDeps();
  const s = { callId: 'ev-1', offerId: 'ev-1', from: U1, to: U2, callType: 'video', expiresAt: 1_045_000 };

  await fanout.sendCallEvent({ type: 'call_end', session: s, userIds: [U2], extra: { missed: true, reason: 'expired', peerId: U1 } });
  assert.equal(sent[0].options.ttl, '3600s');
  assert.equal(sent[0].data.missed, 'true');

  await fanout.sendCallEvent({ type: 'call_end', session: s, userIds: [U1], extra: { missed: false, reason: 'ended', peerId: U2 } });
  assert.equal(sent[1].options.ttl, '45s');

  // U1 has two device tokens (sent[1] and sent[2]); look up entries per event, not fixed offsets.
  await fanout.sendCallEvent({ type: 'missed_call', session: s, userIds: [U2], extra: { peerId: U1, callerName: 'A' } });
  const missedSent = sent.filter((x) => x.data.type === 'missed_call');
  assert.equal(missedSent.length, 1);
  assert.equal(missedSent[0].options.ttl, '3600s');
  assert.equal(missedSent[0].data.channel, 'nextlink_missed_calls');

  await fanout.sendCallEvent({ type: 'call_dismiss', session: s, userIds: [U2], extra: { peerId: U1, deviceId: 'd1' } });
  const dismissSent = sent.filter((x) => x.data.type === 'call_dismiss');
  assert.equal(dismissSent.length, 1);
  assert.equal(dismissSent[0].data.type, 'call_dismiss');
  assert.equal(dismissSent[0].data.deviceId, 'd1');
  const nonMissedEnd = sent.filter((x) => x.data.type === 'call_end' && x.data.missed === 'false');
  assert.equal(nonMissedEnd.length, 2);
  assert.ok(nonMissedEnd.every((x) => x.options.ttl === '45s'));
});

test('withTimeout resolves fallback instead of hanging forever', async () => {
  const slow = new Promise(() => {});
  const val = await withTimeout(slow, 25, { fallback: true });
  assert.deepEqual(val, { fallback: true });
  const fast = await withTimeout(Promise.resolve('ok'), 100, 'fallback');
  assert.equal(fast, 'ok');
});

// ---------------- pushRules + multi-device fanout ----------------

test('computeClosePushPlan: caller cancel while ringing never emits missed call', () => {
  const plan = pushRules.computeClosePushPlan({
    actorIsCaller: true,
    wasRinging: true,
    action: 'end',
    reason: 'caller_cancelled',
    changed: true,
  });
  assert.ok(plan.length >= 1);
  assert.ok(plan.every((p) => p.type !== 'missed_call' && p.extra.missed !== true));
  assert.ok(plan.every((p) => p.ttl !== '3600s'));
  const callee = plan.filter((p) => p.target === 'callee');
  assert.equal(callee.length, 1);
  assert.equal(callee[0].type, 'call_dismiss');
  assert.equal(callee[0].extra.reason, 'caller_cancelled');
  assert.ok(plan.some((p) => p.target === 'actorOtherDevices' && p.type === 'call_dismiss'));
});

test('computeClosePushPlan: callee reject, post-connect end, and no-op close', () => {
  const rej = pushRules.computeClosePushPlan({
    actorIsCaller: false,
    wasRinging: true,
    action: 'reject',
    reason: 'rejected',
    changed: true,
  });
  assert.equal(rej[0].target, 'caller');
  assert.equal(rej[0].type, 'call_rejected');
  assert.equal(rej[0].extra.missed, false);
  assert.ok(rej.every((p) => p.type !== 'missed_call'));

  const endConnected = pushRules.computeClosePushPlan({
    actorIsCaller: false,
    wasRinging: false,
    action: 'end',
    reason: 'ended',
    changed: true,
  });
  const endPeer = endConnected.find((p) => p.target === 'caller');
  assert.equal(endPeer.type, 'call_end');
  assert.equal(endPeer.ttl, '45s');
  assert.equal(endPeer.extra.missed, false);

  assert.deepEqual(pushRules.computeClosePushPlan({
    actorIsCaller: true,
    wasRinging: false,
    action: 'end',
    reason: 'caller_cancelled',
    changed: false,
  }), []);
});

test('isDuplicateAnswerForDevice: missing/empty device is never duplicate; matching device is', () => {
  const s = { state: 'answered', answeredByDevice: 'dev-phone' };
  assert.equal(pushRules.isDuplicateAnswerForDevice(s, ''), false);
  assert.equal(pushRules.isDuplicateAnswerForDevice(s, null), false);
  assert.equal(pushRules.isDuplicateAnswerForDevice(s, undefined), false);
  assert.equal(pushRules.isDuplicateAnswerForDevice(s, 'dev-tablet'), false);
  assert.equal(pushRules.isDuplicateAnswerForDevice(s, 'dev-phone'), true);
  assert.equal(pushRules.isDuplicateAnswerForDevice({ state: 'ringing', answeredByDevice: 'dev-phone' }, 'dev-phone'), false);
});

test('multi-socket registry: roles and devices coexist, same slot replaces only itself', () => {
  const clientsMap = new Map();
  const closed = [];
  const mkWs = (label) => ({
    label,
    readyState: 1,
    close(code, reason) { closed.push({ label, code }); this.readyState = 3; },
  });

  const kPhoneAct = pushRules.socketKeyFor({ deviceId: 'phone', clientRole: 'activity' });
  const kPhoneSvc = pushRules.socketKeyFor({ deviceId: 'phone', clientRole: 'service' });
  const kTabAct = pushRules.socketKeyFor({ deviceId: 'tablet', clientRole: 'activity' });
  assert.notEqual(kPhoneAct, kPhoneSvc);
  assert.notEqual(kPhoneAct, kTabAct);
  assert.equal(pushRules.socketKeyFor({ clientRole: 'activity', connId: 'c1' }), 'conn:c1:activity');

  const ws1 = mkWs('ws1');
  const svc = mkWs('svc');
  const tab = mkWs('tab');
  pushRules.registerSocket(clientsMap, ws1, U1, kPhoneAct);
  pushRules.registerSocket(clientsMap, svc, U1, kPhoneSvc);
  pushRules.registerSocket(clientsMap, tab, U1, kTabAct);
  assert.equal(closed.length, 0);
  assert.equal(clientsMap.get(U1).size, 3);
  assert.equal(pushRules.hasOpenSocket(clientsMap, U1, 1), true);

  const ws2 = mkWs('ws2');
  const r = pushRules.registerSocket(clientsMap, ws2, U1, kPhoneAct);
  assert.equal(r.replaced, ws1);
  assert.deepEqual(closed, [{ label: 'ws1', code: 4000 }]);

  // Stale close of ws1 must NOT evict ws2.
  const staleRemove = pushRules.removeSocket(clientsMap, ws1);
  assert.equal(staleRemove.removed, false);
  assert.equal(staleRemove.remainingForUser, 3);
  assert.equal(clientsMap.get(U1).get(kPhoneAct), ws2);

  // Closing activity socket keeps service + tablet online and user present.
  const actRemove = pushRules.removeSocket(clientsMap, ws2);
  assert.equal(actRemove.removed, true);
  assert.equal(actRemove.remainingForUser, 2);
  assert.equal(pushRules.hasOpenSocket(clientsMap, U1, 1), true);

  pushRules.removeSocket(clientsMap, svc);
  pushRules.removeSocket(clientsMap, tab);
  assert.equal(clientsMap.has(U1), false);
  assert.equal(pushRules.hasOpenSocket(clientsMap, U1, 1), false);
});

test('MessageDedupe mark/has/unmark respects TTL and maxEntries bound', () => {
  let now = 10_000;
  const d = new pushRules.MessageDedupe({ ttlMs: 1_000, maxEntries: 2 });
  assert.equal(d.mark('m1', now), true);
  assert.equal(d.mark('m1', now + 10), false);
  assert.equal(d.has('m1', now + 20), true);
  d.unmark('m1');
  assert.equal(d.has('m1', now + 30), false);
  assert.equal(d.mark('m1', now + 40), true);

  assert.equal(d.mark('m2', now + 50), true);
  assert.equal(d.mark('m3', now + 60), true);
  assert.equal(d.map.size, 2); // m1 evicted by maxEntries
  assert.equal(d.has('m1', now + 70), false);
  assert.equal(d.has('m2', now + 1_100), false); // expired by ttl
  assert.equal(d.has('m3', now + 1_100), false);
});

test('fanout sendToUsers excludeDeviceId skips answering device and keeps other devices', async () => {
  const sent = [];
  const firebaseApi = {
    async sendData(token, data, options) {
      sent.push({ token, data, options });
      return { ok: true };
    },
  };
  const supabaseApi = {
    async getFcmTargetsMany(ids) {
      assert.deepEqual(ids, [U2]);
      return new Map([
        [U2, [
          { token: 'tok_answering_phone', deviceId: 'dev-answering' },
          { token: 'tok_other_tablet', deviceId: 'dev-tablet' },
          { token: 'tok_legacy_no_device', deviceId: null },
        ]],
      ]);
    },
  };
  const fanout = createNotificationFanout({ firebaseApi, supabaseApi, now: () => 5_000 });
  const res = await fanout.sendCallEvent({
    type: 'call_answered_elsewhere',
    session: { callId: 'c-ae', offerId: 'c-ae', from: U1, to: U2, callType: 'audio', expiresAt: 45_000 },
    userIds: [U2],
    extra: { deviceId: 'dev-answering', missed: false, peerId: U1 },
  });
  assert.equal(res.tokensTargeted, 2);
  assert.deepEqual(sent.map((s) => s.token).sort(), ['tok_legacy_no_device', 'tok_other_tablet']);
  assert.ok(sent.every((s) => s.data.type === 'call_answered_elsewhere' && s.data.missed === 'false'));
  assert.ok(sent.every((s) => s.data.deviceId === 'dev-answering')); // original deviceId preserved in payload
});

test('string missed "false" yields 45s TTL and missed channel only on true / missed_call', async () => {
  const { fanout, sent } = makeFakeDeps();
  assert.equal(isMissedFlag('false'), false);
  assert.equal(isMissedFlag(true), true);
  assert.equal(isMissedFlag('true'), true);

  const s = { callId: 'str-false', offerId: 'str-false', from: U1, to: U2, callType: 'audio', expiresAt: 1_045_000 };
  await fanout.sendCallEvent({ type: 'call_end', session: s, userIds: [U2], extra: { missed: 'false', reason: 'caller_cancelled' } });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].options.ttl, '45s');
  assert.equal(sent[0].data.missed, 'false');
  assert.equal(sent[0].data.channel, 'nextlink_calls');

  await fanout.sendCallEvent({ type: 'call_end', session: s, userIds: [U2], extra: { missed: 'true', reason: 'expired' } });
  assert.equal(sent[1].options.ttl, '3600s');
  assert.equal(sent[1].data.missed, 'true');
  assert.equal(sent[1].data.channel, 'nextlink_missed_calls');

  const fb = buildCallEventFcmData('call_dismiss', s, {}, 7000);
  assert.equal(fb.callerName, 'Next Link');
  assert.equal(fb.channel, 'nextlink_calls');
});

test('callSessions.recordAnswerSdp stores only on answered session and wipes on close', () => {
  let now = 50_000;
  const reg = new CallSessionRegistry({ now: () => now });
  reg.createOrGet({ callId: 'sdp-call', from: U1, to: U2, offerSdp: 'offer' });
  assert.equal(reg.recordAnswerSdp('sdp-call', 'answer-too-early'), false);
  reg.accept('sdp-call', U2, 'dev-callee');
  assert.equal(reg.recordAnswerSdp('sdp-call', 'v=0 answer-sdp'), true);
  assert.equal(reg.get('sdp-call').answerSdp, 'v=0 answer-sdp');
  now += 121_000;
  reg._prune(now);
  assert.equal(reg.get('sdp-call').answerSdp, null);

  reg.recordAnswerSdp('sdp-call', 'v=0 answer2');
  reg.close('sdp-call', U2, 'end', now);
  const closed = reg.get('sdp-call');
  assert.equal(closed.answerSdp, null);
  assert.equal(closed.offerSdp, null);
});

test('server/index.js exports runtime without binding ports (require.main guard)', () => {
  const mod = require('./index');
  assert.equal(typeof mod.handleHttpRequest, 'function');
  assert.equal(typeof mod.createRuntime, 'function');
  assert.equal(typeof mod.closeCallSync, 'function');
  assert.equal(typeof mod.processAnswer, 'function');
  assert.equal(typeof mod.dispatchClosePush, 'function');
  assert.ok(mod.sessions);
  // Requiring must not create a listening server handle on default port.
  assert.equal(mod.server, undefined);
});

(async () => {
  let passed = 0;
  for (const t of tests) {
    try {
      await t.fn();
      passed += 1;
      console.log(`PASS  ${t.name}`);
    } catch (err) {
      console.error(`FAIL  ${t.name}`);
      console.error(err);
      process.exitCode = 1;
    }
  }
  console.log(`\n${passed}/${tests.length} server notification tests passed`);
})();
