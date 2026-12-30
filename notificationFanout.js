'use strict';

const {
  buildMessageFcmData,
  buildCallEventFcmData,
  buildCallOfferFcmData,
  ttlSecondsUntil,
  isMissedFlag,
} = require('./notificationPayloads');

const MAX_RECIPIENTS_PER_MESSAGE = 200;
const MAX_TOKENS_PER_FANOUT = 600;
const CONCURRENCY = 8;

function withTimeout(promise, ms, fallbackValue) {
  let timer = null;
  const timeout = new Promise((resolve) => {
    // Must stay ref'd: otherwise a never-settling input promise lets Node exit 0 before the fallback fires.
    timer = setTimeout(() => resolve(fallbackValue), ms);
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function createNotificationFanout(deps = {}) {
  const firebaseApi = deps.firebaseApi || require('./firebase');
  const supabaseApi = deps.supabaseApi || require('./supabase');
  const now = deps.now || (() => Date.now());

  async function fanoutPairs(pairs, data, options) {
    const seen = new Set();
    const uniquePairs = [];
    for (const pair of pairs || []) {
      if (!pair || typeof pair.token !== 'string' || !pair.token) continue;
      if (seen.has(pair.token)) continue;
      seen.add(pair.token);
      uniquePairs.push(pair);
      if (uniquePairs.length >= MAX_TOKENS_PER_FANOUT) break;
    }

    let cursor = 0;
    let okCount = 0;
    let failCount = 0;
    const invalidTokens = new Set();

    async function worker() {
      while (cursor < uniquePairs.length) {
        const idx = cursor++;
        const token = uniquePairs[idx].token;
        let result;
        try {
          result = await firebaseApi.sendData(token, data, options);
        } catch (err) {
          result = { ok: false, error: err && err.message };
        }
        if (result && result.ok) okCount += 1;
        else {
          failCount += 1;
          if (result && (result.unregistered || result.invalidToken)) invalidTokens.add(token);
        }
      }
    }

    const workerCount = Math.min(CONCURRENCY, Math.max(1, uniquePairs.length));
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    if (invalidTokens.size > 0 && typeof supabaseApi.deleteInvalidToken === 'function') {
      await Promise.all(
        Array.from(invalidTokens).map((token) =>
          Promise.resolve(supabaseApi.deleteInvalidToken(token)).catch(() => {})
        )
      );
    }

    return {
      ok: okCount > 0,
      okCount,
      failCount,
      tokensTargeted: uniquePairs.length,
      invalidCount: invalidTokens.size,
    };
  }

  async function sendToUsers(userIds, data, options, userJwt) {
    const ids = Array.from(
      new Set((userIds || []).filter((id) => typeof id === 'string' && id.trim()).map((id) => id.trim()))
    ).slice(0, MAX_RECIPIENTS_PER_MESSAGE);

    const excludeDeviceId = options && typeof options.excludeDeviceId === 'string'
      ? options.excludeDeviceId.trim()
      : '';
    let tokensByUser;
    try {
      if (typeof supabaseApi.getFcmTargetsMany === 'function') {
        const targetsByUser = await supabaseApi.getFcmTargetsMany(ids, userJwt);
        tokensByUser = new Map();
        for (const [uid, targets] of (targetsByUser || new Map()).entries()) {
          const tokens = (targets || [])
            .filter((t) => {
              if (!t || !t.token) return false;
              if (excludeDeviceId && t.deviceId && t.deviceId === excludeDeviceId) return false;
              return true;
            })
            .map((t) => (typeof t === 'string' ? t : t.token));
          tokensByUser.set(uid, tokens);
        }
      } else {
        tokensByUser = await supabaseApi.getFcmTokensMany(ids, userJwt);
      }
    } catch (_) {
      tokensByUser = new Map();
    }

    const pairs = [];
    for (const [uid, tokens] of tokensByUser.entries()) {
      for (const token of tokens || []) pairs.push({ userId: uid, token });
    }
    return fanoutPairs(pairs, data, options);
  }

  async function notifyMessage(input) {
    const message = input.message;
    const blocked = input.blockedIds instanceof Set
      ? input.blockedIds
      : new Set(input.blockedIds || []);
    const seen = new Set();
    const recipientIds = [];
    for (const uid of input.participantIds || []) {
      if (typeof uid !== 'string' || !uid || uid === message.sender_id) continue;
      if (blocked.has(uid) || seen.has(uid)) continue;
      seen.add(uid);
      recipientIds.push(uid);
      if (recipientIds.length >= MAX_RECIPIENTS_PER_MESSAGE) break;
    }

    if (recipientIds.length === 0) {
      return {
        ok: true,
        skipped: 'no_recipients',
        recipients: 0,
        okCount: 0,
        failCount: 0,
        tokensTargeted: 0,
      };
    }

    const data = buildMessageFcmData({
      message,
      senderProfile: input.senderProfile,
      isGroup: !!input.isGroup,
      groupName: input.groupName || '',
      groupAvatar: input.groupAvatar || '',
      nowMs: now(),
    });
    const result = await sendToUsers(
      recipientIds,
      data,
      { ttl: '3600s', collapseKey: `msg_${String(message.id).slice(0, 48)}` },
      input.rawJwt
    );
    return Object.assign({}, result, { recipients: recipientIds.length });
  }

  async function sendCallEvent(input) {
    const type = input.type;
    const data = buildCallEventFcmData(type, input.session, input.extra || {}, now());
    let defaultTtl = '45s';
    if (type === 'missed_call') defaultTtl = '3600s';
    else if (type === 'call_end') defaultTtl = isMissedFlag(input.extra && input.extra.missed) ? '3600s' : '45s';
    else if (type === 'call_rejected') defaultTtl = '60s';

    const callId = input.session && input.session.callId ? input.session.callId : String(now());
    const options = {
      ttl: input.ttl || defaultTtl,
      collapseKey: input.collapseKey || `c_${type}_${callId}`,
    };
    if (type === 'call_answered_elsewhere' && input.extra && input.extra.deviceId) {
      options.excludeDeviceId = String(input.extra.deviceId).slice(0, 128);
    }
    return sendToUsers(input.userIds, data, options, input.rawJwt);
  }

  async function sendCallOfferPush(input) {
    const session = input.session;
    const data = buildCallOfferFcmData({ session, callerProfile: input.callerProfile, nowMs: now() });
    return sendToUsers(
      [session.to],
      data,
      {
        ttl: ttlSecondsUntil(session.expiresAt, now(), 45, 1),
        collapseKey: `offer_${session.callId}`,
      },
      input.rawJwt
    );
  }

  return { notifyMessage, sendCallEvent, sendCallOfferPush, sendToUsers };
}

module.exports = {
  createNotificationFanout,
  withTimeout,
  MAX_RECIPIENTS_PER_MESSAGE,
  MAX_TOKENS_PER_FANOUT,
};
