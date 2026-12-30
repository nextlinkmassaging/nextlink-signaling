'use strict';

const http = require('http');
const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');
const firebase = require('./firebase');
const auth = require('./auth');
const supabase = require('./supabase');
const { CallSessionRegistry, TERMINAL_STATES, cleanId } = require('./callSessions');
const { createNotificationFanout, withTimeout } = require('./notificationFanout');
const {
  GROUP_META_PREFIX,
  MAX_INLINE_SDP_BYTES,
  isMetaOrSilentMessage,
  parseGroupMetaContent,
} = require('./notificationPayloads');
const pushRules = require('./pushRules');
const { createVanishSweeper } = require('./vanishSessions');
const { createProService } = require('./proRoutes');
const { createBanGuard } = require('./banGuard');
const { createAdminPlatformService } = require('./adminPlatformService');
const { createLinkPreviewApi } = require('./linkPreviewRoutes');
const { sanitizeLogArg, createOrphanScheduler } = require('./callPrivacy');
const { createIceServerApi } = require('./iceServers');

const proService = createProService({ supabaseApi: supabase, env: process.env, logger: log });
const banGuard = createBanGuard({ supabaseApi: supabase, logger: log });
const adminPlatformService = createAdminPlatformService({
  supabaseApi: supabase,
  firebaseApi: firebase,
  banGuard,
  env: process.env,
  logger: log,
  authApi: auth,
  isOnline: (uid) => isOnline(uid),
  getOnlineCount: () => countOnlineUsers(),
  disconnectUser: (uid, code, reason) => disconnectUserSockets(uid, code, reason),
});
const linkPreviewApi = createLinkPreviewApi({ supabaseApi: supabase, env: process.env, logger: log });
const iceServerApi = createIceServerApi({ env: process.env, logger: log });

const PORT = process.env.PORT || 3000;
const PUSH_SECRET = process.env.PUSH_SECRET || '';

const PRESENCE_ONLINE_MS = 75_000;
const MAX_WS_PAYLOAD = 512 * 1024;
const MAX_PENDING_OFFERS = 2_000;
const MAX_BLOCK_CACHE = 5_000;
const BLOCK_CACHE_TTL_MS = 15_000;
const PROFILE_CACHE_TTL_MS = 30_000;
const MAX_PROFILE_CACHE = 500;
const MAX_CALL_ID = 128;

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const sessions = new CallSessionRegistry();
const fanout = createNotificationFanout({ firebaseApi: firebase, supabaseApi: supabase });

const clients = new Map();
const pendingOffers = new Map();
const presence = new Map();
const blockCache = new Map();
const profileCache = new Map();

const messageDedupe = new pushRules.MessageDedupe();

process.on('unhandledRejection', (err) => {
  log('unhandledRejection', (err && err.message) || String(err));
});

function log(...args) {
  // Never let SDP, ICE candidates, IPs, tokens or URL query credentials reach stdout.
  console.log(new Date().toISOString(), ...args.map(sanitizeLogArg));
}

const orphanScheduler = createOrphanScheduler({
  registry: sessions,
  logger: log,
  onOrphan(userId, active) {
    for (const s of active) {
      const ctx = closeCallSync({
        actorId: userId,
        callId: s.callId,
        action: 'end',
        reason: 'network_lost',
      });
      if (ctx && ctx.ok) dispatchClosePush(ctx, null);
    }
    log('orphan call cleanup', 'user', userId, 'sessions', active.length);
  },
});

function touchPresence(userId, online, hidden) {
  const previous = presence.get(userId);
  presence.set(userId, {
    lastSeen: Date.now(),
    online: typeof online === 'boolean' ? online : previous?.online || false,
    hidden: typeof hidden === 'boolean' ? hidden : previous?.hidden || false,
  });
}

function presenceView(userId) {
  const record = presence.get(userId);
  if (!record) return null;
  const online = record.online && Date.now() - record.lastSeen < PRESENCE_ONLINE_MS;
  if (!online && Date.now() - record.lastSeen >= PRESENCE_ONLINE_MS && record.online) {
    record.online = false;
  }
  return {
    online,
    lastSeen: new Date(record.lastSeen).toISOString(),
    hidden: record.hidden,
  };
}

function sendJson(res, status, body) {
  if (!res || res.writableEnded || res.destroyed) return;
  try {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payload, 'utf8'),
    });
    res.end(payload);
  } catch (_) {}
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > limit) {
        tooLarge = true;
        chunks.length = 0;
        reject(new Error('body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) return;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (!tooLarge) reject(err);
    });
  });
}

async function readJsonBody(req, limit = 64 * 1024) {
  const raw = await readBody(req, limit);
  if (!raw || !raw.trim()) return {};
  return JSON.parse(raw);
}

function requireAuthUser(req, res) {
  const rawJwt = auth.bearerRaw(req);
  if (!rawJwt) {
    sendJson(res, 401, { ok: false, error: 'unauthorized' });
    return null;
  }
  const payload = auth.verifyToken(rawJwt);
  if (!payload || !payload.sub) {
    sendJson(res, 401, { ok: false, error: 'unauthorized' });
    return null;
  }
  if (banGuard.isKnownBanned(payload.sub)) {
    sendJson(res, 403, { ok: false, error: 'account_banned' });
    return null;
  }
  if (banGuard.isSuspended(payload.sub)) {
    sendJson(res, 403, { ok: false, error: 'account_suspended' });
    return null;
  }
  if (banGuard.isSessionRevoked(payload.sub, payload.iat)) {
    sendJson(res, 401, { ok: false, error: 'session_revoked' });
    return null;
  }
  return { userId: payload.sub, rawJwt, payload };
}

function isOnline(userId) {
  return pushRules.hasOpenSocket(clients, userId, WebSocket.OPEN);
}

function countOnlineUsers() {
  let count = 0;
  for (const userId of clients.keys()) {
    if (banGuard.isKnownBanned(userId) || banGuard.isSuspended(userId)) continue;
    if (isOnline(userId)) count += 1;
  }
  return count;
}

function sendWsJson(targetWs, payload) {
  if (!targetWs || targetWs.readyState !== WebSocket.OPEN) return false;
  try {
    targetWs.send(JSON.stringify(payload));
    return true;
  } catch (_) {
    return false;
  }
}

function disconnectUserSockets(userId, code = 4003, reason = 'account_banned') {
  const userMap = clients.get(userId);
  if (!userMap || typeof userMap.values !== 'function') return;
  const closeCode = Number.isInteger(code) && code >= 1000 && code <= 4999 ? code : 4003;
  const closeReason = cleanStr(reason, 120) || 'disconnected';
  for (const targetWs of Array.from(userMap.values())) {
    sendWsJson(targetWs, { type: 'error', error: closeReason });
    try { targetWs.close(closeCode, closeReason); } catch (_) {}
  }
}

function disconnectBannedUser(userId) {
  disconnectUserSockets(userId, 4003, 'account_banned');
}

function sendWsToUser(userId, payload) {
  if (!userId || banGuard.isKnownBanned(userId) || banGuard.isSuspended(userId)) return false;
  const userMap = clients.get(userId);
  if (!userMap || typeof userMap.values !== 'function') return false;
  let sent = false;
  for (const targetWs of userMap.values()) {
    if (sendWsJson(targetWs, payload)) sent = true;
  }
  return sent;
}

function safeSecretEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function cleanStr(value, maxLen = 200) {
  return typeof value === 'string' ? value.trim().slice(0, maxLen) : '';
}

function rememberPendingOffer(session, offerSdp) {
  const now = Date.now();
  for (const [id, entry] of pendingOffers) {
    if (entry.expiresAt <= now) pendingOffers.delete(id);
  }
  pendingOffers.set(session.callId, {
    from: session.from,
    to: session.to,
    callType: session.callType,
    offerSdp: typeof offerSdp === 'string' ? offerSdp : null,
    createdAt: session.createdAt || now,
    expiresAt: session.expiresAt,
  });
  while (pendingOffers.size > MAX_PENDING_OFFERS) {
    const oldestKey = pendingOffers.keys().next().value;
    pendingOffers.delete(oldestKey);
  }
}

function extendPendingOffer(callId, ms = 120_000) {
  const entry = pendingOffers.get(callId);
  if (!entry) return;
  entry.expiresAt = Math.max(entry.expiresAt || 0, Date.now() + ms);
}

function blockCacheGet(from, to) {
  const entry = blockCache.get(`${from}>${to}`);
  if (!entry) return null;
  if (Date.now() - entry.at > BLOCK_CACHE_TTL_MS) {
    blockCache.delete(`${from}>${to}`);
    return null;
  }
  return entry.blocked;
}

function blockCacheSet(from, to, blocked) {
  const now = Date.now();
  if (blockCache.size >= MAX_BLOCK_CACHE) {
    for (const [k, v] of blockCache) {
      if (now - v.at > BLOCK_CACHE_TTL_MS) blockCache.delete(k);
    }
    while (blockCache.size >= MAX_BLOCK_CACHE) {
      const oldest = blockCache.keys().next().value;
      blockCache.delete(oldest);
    }
  }
  blockCache.set(`${from}>${to}`, { blocked: !!blocked, at: now });
}

function peekCachedProfile(userId) {
  if (!userId) return null;
  const hit = profileCache.get(userId);
  return hit && hit.expiresAt > Date.now() ? hit.profile : null;
}

async function cachedProfile(userId, rawJwt) {
  if (!userId) return null;
  const now = Date.now();
  const hit = profileCache.get(userId);
  if (hit && hit.expiresAt > now) return hit.profile;
  const profile = await supabase.getProfile(userId, rawJwt).catch(() => null);
  if (profileCache.size >= MAX_PROFILE_CACHE) {
    for (const [k, v] of profileCache) {
      if (v.expiresAt <= now) profileCache.delete(k);
    }
    while (profileCache.size >= MAX_PROFILE_CACHE) {
      const oldest = profileCache.keys().next().value;
      profileCache.delete(oldest);
    }
  }
  profileCache.set(userId, { profile: profile || null, expiresAt: now + PROFILE_CACHE_TTL_MS });
  return profile || null;
}

function backgroundTask(label, promise, timeoutMs = 15_000) {
  withTimeout(Promise.resolve(promise), timeoutMs, null).catch((err) => {
    log(label, 'failed', (err && err.message) || String(err));
  });
}

async function sendCallEventSafe(label, input) {
  const res = await fanout.sendCallEvent(input);
  log(label, input.type, 'targets', res.tokensTargeted, 'ok', res.okCount, 'fail', res.failCount);
  return res;
}

function emitCallEventAfterClose(input) {
  return cachedProfile(input.session.from, input.rawJwt).then((profile) => {
    const extra = Object.assign({}, input.extra || {});
    if (!extra.callerName && profile) extra.callerName = profile.full_name || profile.username || '';
    if (!extra.callerAvatar && profile && profile.avatar_url) extra.callerAvatar = profile.avatar_url;
    return sendCallEventSafe('close-push', Object.assign({}, input, { extra }));
  });
}

/**
 * Pure synchronous close: mutates session state and delivers peer WS signals
 * before returning. Never awaits network so WS latency is unaffected.
 */
const legacyClosedCalls = new Map();

function closeCallSync({ actorId, targetPeerId, callId, action, reason, respondWs }) {
  const cleanCallId = cleanId(callId);
  let session = cleanCallId ? sessions.get(cleanCallId) : null;
  if (!session && targetPeerId) {
    session = sessions.findActiveBetween(actorId, targetPeerId);
  }

  let s;
  let previousState;
  let changed;
  let resCode = 200;
  let resError = null;

  let duplicateClose = false;
  if (session) {
    const res = sessions.close(session.callId, actorId, action);
    if (!res.ok) {
      return { ok: false, code: res.code || 400, error: res.error || 'close_failed' };
    }
    s = res.session;
    previousState = res.previousState;
    changed = res.changed;
    resCode = res.code || 200;
  } else {
    const peer = cleanStr(targetPeerId, 128);
    if (!peer || peer === actorId) {
      return { ok: false, code: 400, error: 'invalid_recipient' };
    }
    const legacyKey = cleanCallId || `${actorId}:${peer}:${action}`;
    const nowMs = Date.now();
    if (legacyClosedCalls.size > 1000) {
      for (const [k, ts] of legacyClosedCalls) {
        if (nowMs - ts > 300_000) legacyClosedCalls.delete(k);
      }
    }
    const prevLegacy = legacyClosedCalls.get(legacyKey);
    if (prevLegacy && nowMs - prevLegacy < 300_000) duplicateClose = true;
    else legacyClosedCalls.set(legacyKey, nowMs);

    // Legacy fallback where session isn't in memory: otherId is always peer.
    s = {
      callId: cleanCallId || '',
      offerId: cleanCallId || '',
      from: action === 'reject' ? peer : actorId,
      to: action === 'reject' ? actorId : peer,
      callType: 'audio',
      state: action === 'reject' ? 'declined' : 'ended',
      createdAt: Date.now(),
      expiresAt: Date.now(),
    };
    previousState = duplicateClose ? 'ended' : 'ringing';
    changed = !duplicateClose;
    resCode = 200;
    resError = 'legacy_no_session';
  }

  if (s.callId && changed) pendingOffers.delete(s.callId);

  const otherId = s.from === actorId ? s.to : s.from;
  const isRejectSignal = action === 'reject' && previousState === 'ringing';
  const wsType = isRejectSignal ? 'call-reject' : 'call-end';
  const reasonText =
    cleanStr(reason, 40) ||
    cleanStr(s.reason, 40) ||
    (isRejectSignal ? 'rejected' : (previousState === 'ringing' && s.from === actorId ? 'caller_cancelled' : 'ended'));

  const peerWsDelivered = changed
    ? sendWsToUser(otherId, {
        type: wsType,
        from: actorId,
        to: otherId,
        callId: s.callId || undefined,
        reason: reasonText,
        missed: false,
      })
    : false;

  // Tell the actor's other devices (and background sockets) to dismiss locally
  // without reporting a missed call. Receivers ignore when not ringing/matching.
  if (changed) {
    sendWsToUser(actorId, {
      type: 'call-dismiss',
      from: otherId,
      to: actorId,
      callId: s.callId || undefined,
      reason: reasonText,
      missed: false,
    });
  }

  if (respondWs) {
    sendWsJson(respondWs, {
      type: 'call-close-ack',
      callId: s.callId || undefined,
      ok: true,
      state: s.state,
      code: resCode,
      note: resError || undefined,
    });
  }

  return {
    ok: true,
    code: resCode,
    s,
    actorId,
    otherId,
    previousState,
    changed,
    action,
    reasonText,
    wasRinging: previousState === 'ringing',
    isRejectSignal,
    peerWsDelivered,
  };
}

function dispatchClosePush(ctx, rawJwt) {
  const { s, actorId, changed, wasRinging } = ctx;
  const actorIsCaller = s.from === actorId;
  const reason =
    cleanStr(ctx.reasonText || s.reason || '', 40) ||
    (wasRinging && actorIsCaller ? 'caller_cancelled' : 'ended');
  const plan = pushRules.computeClosePushPlan({
    actorIsCaller,
    wasRinging,
    action: ctx.action || (ctx.isRejectSignal ? 'reject' : 'end'),
    reason,
    changed,
  });
  if (!plan.length) return;

  backgroundTask('close-fcm', (async () => {
    await Promise.all(plan.map((item) => {
      const userIds =
        item.target === 'callee' ? [s.to] :
        item.target === 'caller' ? [s.from] :
        [actorId];
      const peerId =
        item.target === 'callee' ? s.from :
        item.target === 'caller' ? s.to :
        ctx.otherId;
      return emitCallEventAfterClose({
        type: item.type,
        session: s,
        userIds,
        ttl: item.ttl,
        rawJwt,
        extra: Object.assign({}, item.extra, { peerId }),
      });
    }));
  })());
}

function processAnswer({ calleeId, targetCallerId, sdp, callId, deviceId, rawJwt, calleeWs }) {
  const cleanCallId = cleanId(callId);
  let session = cleanCallId ? sessions.get(cleanCallId) : null;
  if (!session && targetCallerId) {
    const candidate = sessions.findActiveBetween(calleeId, targetCallerId);
    if (candidate && candidate.from === targetCallerId && candidate.to === calleeId) {
      session = candidate;
    }
  }

  const fail = (code, error) => {
    if (calleeWs) {
      sendWsJson(calleeWs, {
        type: 'call-answer-failed',
        callId: (session && session.callId) || cleanCallId || undefined,
        reason: error,
      });
    }
    return { ok: false, code, error };
  };

  if (calleeId) {
    let answerBlockReason = null;
    if (banGuard.isKnownBanned(calleeId)) answerBlockReason = 'account_banned';
    else if (banGuard.isSuspended(calleeId)) answerBlockReason = 'account_suspended';
    else if (adminPlatformService.isMaintenanceMode()) answerBlockReason = 'maintenance_mode';
    else if (!adminPlatformService.isFeatureEnabled('calling')) answerBlockReason = 'feature_disabled';
    else if (banGuard.isRestricted(calleeId, 'calling')) answerBlockReason = 'feature_restricted';
    if (answerBlockReason) return fail(403, answerBlockReason);
  }

  if (typeof sdp !== 'string' || !sdp.trim() || sdp.length > 200_000) {
    return fail(400, 'invalid_sdp');
  }
  if (!session) return fail(404, 'not_found');
  if (session.to !== calleeId || (targetCallerId && session.from !== targetCallerId)) {
    return fail(403, 'forbidden');
  }

  const device = cleanStr(deviceId, 128);
  let acceptResult;
  if (pushRules.isDuplicateAnswerForDevice(session, device)) {
    acceptResult = { ok: true, code: 200, alreadyAccepted: true, session };
  } else {
    acceptResult = sessions.accept(session.callId, calleeId, device || undefined);
  }

  if (!acceptResult.ok) {
    return fail(acceptResult.code || 409, acceptResult.error || 'rejected');
  }

  const s = acceptResult.session;
  sessions.recordAnswerSdp(s.callId, sdp);
  extendPendingOffer(s.callId, 120_000);
  const callerWsDelivered = sendWsToUser(s.from, {
    type: 'call-answer',
    from: calleeId,
    to: s.from,
    sdp,
    callId: s.callId,
    offerId: s.callId || s.offerId,
    deviceId: device || undefined,
  });

  if (!acceptResult.alreadyAccepted) {
    // Instant WS dismiss for callee's other sockets; answering device filters
    // itself out via deviceId so it never closes the call it just accepted.
    sendWsToUser(s.to, {
      type: 'call-dismiss',
      from: s.from,
      to: s.to,
      callId: s.callId,
      reason: 'answered_elsewhere',
      missed: false,
      deviceId: device || undefined,
    });
  }

  backgroundTask('answer-fcm', (async () => {
    const jobs = [];
    if (!acceptResult.alreadyAccepted) {
      jobs.push(
        sendCallEventSafe('answered-elsewhere', {
          type: 'call_answered_elsewhere',
          session: s,
          userIds: [s.to],
          ttl: '60s',
          rawJwt,
          extra: { deviceId: device, peerId: s.from, missed: false },
        })
      );
    }
    if (!callerWsDelivered) {
      const baseData = {
        type: 'call_answer',
        channel: 'nextlink_calls',
        callId: s.callId,
        offerId: s.callId || s.offerId,
        callerId: s.from,
        peerId: s.to,
        callType: s.callType,
        sentAt: String(Date.now()),
      };
      const withSdp = Object.assign({}, baseData, { sdp });
      const includeSdp =
        Buffer.byteLength(sdp, 'utf8') <= MAX_INLINE_SDP_BYTES &&
        Buffer.byteLength(JSON.stringify(withSdp), 'utf8') < 3400;
      // Even when SDP is too large for inline FCM, send a ping so caller polls /call-status.
      const fcmData = includeSdp ? withSdp : Object.assign(baseData, { sdpOmitted: 'true' });
      jobs.push(
        fanout.sendToUsers(
          [s.from],
          fcmData,
          { ttl: '60s', collapseKey: `ans_${s.callId}`.slice(0, 64) },
          rawJwt
        )
      );
    }
    await Promise.all(jobs);
  })());

  return {
    ok: true,
    code: 200,
    session: s,
    alreadyAccepted: !!acceptResult.alreadyAccepted,
    callerWsDelivered,
  };
}

function handleWsOffer(ws, msg) {
  const from = ws.userId;
  const to = cleanStr(msg.to, 128);
  if (!to || to === from) return;
  let offerBlockReason = null;
  if (banGuard.isKnownBanned(from)) offerBlockReason = 'account_banned';
  else if (banGuard.isSuspended(from)) offerBlockReason = 'account_suspended';
  else if (adminPlatformService.isMaintenanceMode()) offerBlockReason = 'maintenance_mode';
  else if (!adminPlatformService.isFeatureEnabled('calling')) offerBlockReason = 'feature_disabled';
  else if (banGuard.isRestricted(from, 'calling')) offerBlockReason = 'feature_restricted';
  else if (banGuard.isKnownBanned(to) || banGuard.isSuspended(to)) offerBlockReason = 'unavailable';
  if (offerBlockReason) {
    sendWsJson(ws, {
      type: 'call-end',
      from: to,
      to: from,
      callId: cleanId(msg.callId) || undefined,
      reason: offerBlockReason,
    });
    return;
  }
  if (typeof msg.sdp !== 'string' || !msg.sdp || msg.sdp.length > 200_000) return;

  const blockedCached = blockCacheGet(from, to);
  const requestedId = cleanId(msg.callId);
  if (blockedCached === true) {
    sendWsJson(ws, {
      type: 'call-end',
      from: to,
      to: from,
      callId: requestedId || undefined,
      reason: 'unavailable',
    });
    return;
  }

  const callId = requestedId || crypto.randomUUID();
  const callType = msg.callType === 'video' ? 'video' : 'audio';
  const created = sessions.createOrGet({
    callId,
    from,
    to,
    callType,
    offerSdp: msg.sdp,
  });

  if (!created.ok) {
    sendWsJson(ws, {
      type: 'call-end',
      from: to,
      to: from,
      callId,
      reason: created.error || 'unavailable',
    });
    return;
  }

  const s = created.session;
  const wsToken = ws.token;
  rememberPendingOffer(s, msg.sdp);

  const cachedSender = peekCachedProfile(from);
  const cachedCallerName = cachedSender
    ? (cachedSender.full_name || cachedSender.username || '')
    : '';

  const calleeWsDelivered = sendWsToUser(s.to, {
    type: 'call-offer',
    from: s.from,
    to: s.to,
    sdp: msg.sdp,
    callType: s.callType,
    callId: s.callId,
    offerId: s.offerId || s.callId,
    expiresAt: s.expiresAt,
    callerName: cachedCallerName,
  });

  sendWsJson(ws, {
    type: 'call-created',
    callId: s.callId,
    offerId: s.offerId || s.callId,
    expiresAt: s.expiresAt,
    state: s.state,
  });

  if (!calleeWsDelivered) {
    // Client keeps ringing locally (CallActivity.onPeerOffline) while FCM wakes callee.
    sendWsJson(ws, { type: 'peer-offline', to: s.to, userId: s.to });
  }

  log('offer', s.callId.slice(0, 12), 'from', s.from, 'to', s.to, 'calleeWs', calleeWsDelivered);

  backgroundTask('offer-push', (async () => {
    if (blockedCached === null) {
      const blocked = await supabase.getBlockedUserIds(s.from, [s.to]).catch(() => new Set());
      const isBlocked = blocked.has(s.to);
      blockCacheSet(s.from, s.to, isBlocked);
      if (isBlocked) {
        const ctx = closeCallSync({
          actorId: s.from,
          targetPeerId: s.to,
          callId: s.callId,
          action: 'end',
          reason: 'unavailable',
        });
        if (ctx.ok) dispatchClosePush(ctx, wsToken);
        return;
      }
    }

    // Re-check live state so an already cancelled/declined call never pushes a ring.
    const current = sessions.get(s.callId) || s;
    if (current.state !== 'ringing') return;
    const callerProfile = (await withTimeout(cachedProfile(s.from, wsToken), 1_500, null)) || cachedSender;
    const result = await fanout.sendCallOfferPush({
      session: current,
      callerProfile,
      rawJwt: wsToken,
    });
    log('offer push', s.callId.slice(0, 12), 'targets', result.tokensTargeted, 'ok', result.okCount);
  })());
}

function handleWsAnswer(ws, msg) {
  const to = cleanStr(msg.to, 128);
  const result = processAnswer({
    calleeId: ws.userId,
    targetCallerId: to || undefined,
    sdp: msg.sdp,
    callId: msg.callId,
    deviceId: msg.deviceId,
    rawJwt: ws.token,
    calleeWs: ws,
  });
  log('ws answer', result.ok ? 'ok' : result.error, result.session ? result.session.callId.slice(0, 12) : '');
}

function handleWsClose(ws, msg, action) {
  const to = cleanStr(msg.to, 128);
  const ctx = closeCallSync({
    actorId: ws.userId,
    targetPeerId: to || undefined,
    callId: msg.callId,
    action,
    reason: msg.reason,
  });
  if (!ctx.ok) {
    sendWsJson(ws, {
      type: 'call-close-ack',
      callId: cleanId(msg.callId) || undefined,
      ok: false,
      error: ctx.error,
      code: ctx.code,
    });
    return;
  }
  ctx.action = action;
  dispatchClosePush(ctx, ws.token);
  log('ws close', action, ctx.s.callId ? ctx.s.callId.slice(0, 12) : 'legacy', 'changed', ctx.changed);
}

function register(ws, userId, token, deviceId, clientRole) {
  if (!userId || typeof userId !== 'string') return;
  const payload = auth.verifyToken(token);
  if (!payload || payload.sub !== userId) {
    sendWsJson(ws, { type: 'error', error: 'unauthorized' });
    try { ws.close(4001, 'unauthorized'); } catch (_) {}
    log('rejected unauthorized register for', userId);
    return;
  }

  if (banGuard.isSessionRevoked(userId, payload.iat)) {
    sendWsJson(ws, { type: 'error', error: 'session_revoked' });
    try { ws.close(4004, 'session_revoked'); } catch (_) {}
    return;
  }

  if (banGuard.isKnownBanned(userId) || banGuard.isSuspended(userId)) {
    const reason = banGuard.isKnownBanned(userId) ? 'account_banned' : 'account_suspended';
    sendWsJson(ws, { type: 'error', error: reason });
    try { ws.close(4003, reason); } catch (_) {}
    log('rejected moderated register for', userId, reason);
    return;
  }

  banGuard.checkFull(userId).then((st) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    if (banGuard.isSessionRevoked(userId, payload.iat)) {
      sendWsJson(ws, { type: 'error', error: 'session_revoked' });
      try { ws.close(4004, 'session_revoked'); } catch (_) {}
      return;
    }
    if (st && (st.banned || st.suspended || banGuard.isKnownBanned(userId) || banGuard.isSuspended(userId))) {
      const reason = (st.banned || banGuard.isKnownBanned(userId)) ? 'account_banned' : 'account_suspended';
      sendWsJson(ws, { type: 'error', error: reason });
      try { ws.close(4003, reason); } catch (_) {}
      log('rejected moderated register for', userId, reason);
      return;
    }
    completeRegister(ws, userId, token, deviceId, clientRole);
  }).catch(() => {
    if (ws.readyState === WebSocket.OPEN) completeRegister(ws, userId, token, deviceId, clientRole);
  });
}

function completeRegister(ws, userId, token, deviceId, clientRole) {
  const cleanDeviceId = cleanStr(deviceId, 128) || ws.deviceId || '';
  const role = cleanStr(clientRole, 32) || ws.clientRole || 'default';
  if (ws.userId && ws.userId !== userId) {
    pushRules.removeSocket(clients, ws);
  }
  ws.deviceId = cleanDeviceId;
  ws.clientRole = role;
  const socketKey = pushRules.socketKeyFor({
    deviceId: cleanDeviceId,
    clientRole: role,
    connId: ws.connId,
  });

  pushRules.registerSocket(clients, ws, userId, socketKey);
  ws.token = token;
  orphanScheduler.cancel(userId);
  touchPresence(userId, true, undefined);
  adminPlatformService.recordBridgeUser(userId, null);

  sendWsJson(ws, { type: 'registered', userId, deviceId: cleanDeviceId || undefined, role });
  log('registered signaling user', userId, 'role', role);
}

function handleWsMessage(ws, raw) {
  let msg;
  try { msg = JSON.parse(raw.toString()); } catch (_) { return; }
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'register') {
    register(
      ws,
      msg.userId,
      msg.token,
      msg.deviceId || ws.deviceId,
      msg.role || msg.clientRole || ws.clientRole
    );
    return;
  }

  if (msg.type === 'ping') {
    sendWsJson(ws, { type: 'pong', t: Date.now() });
    return;
  }

  if (!ws.userId) return;
  if (banGuard.isKnownBanned(ws.userId) || banGuard.isSuspended(ws.userId)) return;
  if (msg.type === 'presence') {
    if (typeof msg.userId !== 'string' || !msg.userId) return;
    sendWsJson(ws, { type: 'presence', userId: msg.userId, online: isOnline(msg.userId) });
    return;
  }

  switch (msg.type) {
    case 'call-offer':
      handleWsOffer(ws, msg);
      return;
    case 'call-answer':
      handleWsAnswer(ws, msg);
      return;
    case 'call-reject':
      handleWsClose(ws, msg, 'reject');
      return;
    case 'call-end':
    case 'call-dismiss':
      handleWsClose(ws, msg, 'end');
      return;
    case 'ice-candidate': {
      if (adminPlatformService.isMaintenanceMode() || !adminPlatformService.isFeatureEnabled('calling')) return;
      if (banGuard.isRestricted(ws.userId, 'calling')) return;
      const to = cleanStr(msg.to, 128);
      if (!to || to === ws.userId) return;
      if (typeof msg.candidate !== 'string' || !msg.candidate) return;
      sendWsToUser(to, {
        type: 'ice-candidate',
        from: ws.userId,
        to,
        candidate: msg.candidate,
        sdpMid: typeof msg.sdpMid === 'string' ? msg.sdpMid : '',
        sdpMLineIndex: Number.isInteger(msg.sdpMLineIndex) ? msg.sdpMLineIndex : 0,
        callId: cleanId(msg.callId) || undefined,
      });
      return;
    }
    default:
      return;
  }
}

async function handleNotifyMessage(req, res, authInfo) {
  const { userId: sub, rawJwt } = authInfo;
  if (adminPlatformService.isMaintenanceMode()) {
    sendJson(res, 503, { ok: false, error: 'maintenance_mode' });
    return;
  }
  if (banGuard.isRestricted(sub, 'messaging')) {
    sendJson(res, 403, { ok: false, error: 'feature_restricted' });
    return;
  }
  if (!adminPlatformService.isFeatureEnabled('messaging')) {
    sendJson(res, 403, { ok: false, error: 'feature_disabled' });
    return;
  }
  adminPlatformService.recordBridgeUser(sub, null);
  let body;
  try {
    body = await readJsonBody(req, 16 * 1024);
  } catch (err) {
    sendJson(res, 400, { ok: false, error: err.message });
    return;
  }

  const messageId = typeof body.messageId === 'string' ? body.messageId.trim() : '';
  const conversationId = typeof body.conversationId === 'string' ? body.conversationId.trim() : '';
  if (!UUID_RE.test(messageId) || !UUID_RE.test(conversationId)) {
    sendJson(res, 400, { ok: false, error: 'invalid_ids' });
    return;
  }

  const msgColumns = 'id,conversation_id,sender_id,type,content,media_url,created_at,expires_at,deleted_for_everyone';
  let msgRes = await supabase.restGetAsUser(
    `messages?id=eq.${encodeURIComponent(messageId)}&select=${msgColumns},is_vanish&limit=1`,
    rawJwt
  );
  // Tolerate databases where vanish_mode.sql has not been applied yet.
  if (!msgRes.ok && (msgRes.status === 400 || msgRes.status === 404)) {
    msgRes = await supabase.restGetAsUser(
      `messages?id=eq.${encodeURIComponent(messageId)}&select=${msgColumns}&limit=1`,
      rawJwt
    );
  }
  const row = msgRes.ok && Array.isArray(msgRes.data) ? msgRes.data[0] : null;
  if (!row) {
    sendJson(res, msgRes.status === 0 ? 502 : 403, { ok: false, error: 'message_not_visible' });
    return;
  }
  if (String(row.conversation_id).toLowerCase() !== conversationId.toLowerCase()) {
    sendJson(res, 400, { ok: false, error: 'conversation_mismatch' });
    return;
  }
  if (String(row.sender_id).toLowerCase() !== String(sub).toLowerCase()) {
    sendJson(res, 403, { ok: false, error: 'forbidden_sender' });
    return;
  }

  if (
    isMetaOrSilentMessage(row) ||
    (row.expires_at && Number.isFinite(Date.parse(row.expires_at)) && Date.parse(row.expires_at) <= Date.now())
  ) {
    sendJson(res, 200, { ok: true, skipped: 'meta_or_expired', pushed: 0, failed: 0, recipients: 0 });
    return;
  }

  // Optional file_name lookup (only for file types, so schema without file_name never breaks text/media).
  if (row.type === 'file' || row.type === 'document') {
    const fnRes = await supabase.restGetAsUser(
      `messages?id=eq.${encodeURIComponent(messageId)}&select=file_name&limit=1`,
      rawJwt
    );
    if (fnRes.ok && Array.isArray(fnRes.data) && fnRes.data[0]) {
      row.file_name = fnRes.data[0].file_name || '';
    }
  }

  const partRes = await supabase.restGetAsUser(
    `participants?conversation_id=eq.${encodeURIComponent(conversationId)}&select=user_id&limit=500`,
    rawJwt
  );
  if (!partRes.ok || !Array.isArray(partRes.data) || partRes.data.length === 0) {
    sendJson(res, 403, { ok: false, error: 'forbidden_participants' });
    return;
  }
  const participantIds = Array.from(new Set(partRes.data.map((p) => p && p.user_id).filter(Boolean)));
  if (!participantIds.some((id) => String(id).toLowerCase() === String(sub).toLowerCase())) {
    sendJson(res, 403, { ok: false, error: 'not_participant' });
    return;
  }

  if (!messageDedupe.mark(messageId)) {
    sendJson(res, 200, { ok: true, duplicate: true, pushed: 0, failed: 0, recipients: 0 });
    return;
  }

  try {
    const convInfo = await loadConversationInfo(conversationId, participantIds, sub, rawJwt);
    const recipientIds = participantIds.filter((id) => String(id).toLowerCase() !== String(sub).toLowerCase());
    const blockedIds = await supabase.getBlockedUserIds(sub, recipientIds).catch(() => new Set());
    const senderProfile = await cachedProfile(sub, rawJwt);

    const result = await withTimeout(
      fanout.notifyMessage({
        message: row,
        participantIds: recipientIds,
        blockedIds,
        senderProfile,
        isGroup: convInfo.isGroup,
        groupName: convInfo.groupName,
        groupAvatar: convInfo.groupAvatar,
        rawJwt,
      }),
      12_000,
      { ok: false, error: 'timeout', okCount: 0, failCount: recipientIds.length }
    );

    log('notify-message', messageId.slice(0, 8), 'group', convInfo.isGroup, 'recipients', recipientIds.length,
      'pushed', result.okCount || 0, 'failed', result.failCount || 0);
    sendJson(res, 200, {
      ok: true,
      pushed: result.okCount || 0,
      failed: result.failCount || 0,
      recipients: result.recipients != null ? result.recipients : recipientIds.length,
    });
  } catch (err) {
    messageDedupe.unmark(messageId);
    throw err;
  }
}

async function loadConversationInfo(conversationId, participantIds, sub, rawJwt) {
  const fallback = { isGroup: false, groupName: '', groupAvatar: '' };
  try {
    let convRes = await supabase.restGet(
      `conversations?id=eq.${encodeURIComponent(conversationId)}&select=id,type,group_name,group_photo_url&limit=1`,
      { userJwt: rawJwt }
    );
    if (!convRes.ok) {
      convRes = await supabase.restGet(
        `conversations?id=eq.${encodeURIComponent(conversationId)}&select=id,type&limit=1`,
        { userJwt: rawJwt }
      );
    }
    const conv = convRes.ok && Array.isArray(convRes.data) ? convRes.data[0] : null;
    const isGroup = conv && conv.type === 'group';
    if (!isGroup) return fallback;

    let groupName = conv.group_name && String(conv.group_name).trim() ? String(conv.group_name).trim() : '';
    let groupAvatar = conv.group_photo_url && String(conv.group_photo_url).trim() ? String(conv.group_photo_url).trim() : '';

    if (!groupName) {
      const metaRes = await withTimeout(
        supabase.restGetAsUser(
          `messages?conversation_id=eq.${encodeURIComponent(conversationId)}&content=like.${encodeURIComponent(GROUP_META_PREFIX + '*')}&select=content&order=created_at.desc&limit=1`,
          rawJwt
        ),
        4_000,
        null
      );
      const metaRow = metaRes && metaRes.ok && Array.isArray(metaRes.data) ? metaRes.data[0] : null;
      const meta = metaRow ? parseGroupMetaContent(metaRow.content) : null;
      if (meta) {
        if (meta.name) groupName = meta.name;
        if (!groupAvatar && meta.photoUrl) groupAvatar = meta.photoUrl;
      }
    }

    if (!groupName) {
      const otherIds = participantIds.filter((id) => String(id).toLowerCase() !== String(sub).toLowerCase()).slice(0, 30);
      const profiles = await withTimeout(supabase.getProfiles(otherIds, rawJwt), 4_000, new Map());
      const names = [];
      for (const id of otherIds) {
        const p = profiles && profiles.get ? profiles.get(id) : null;
        if (p) names.push((p.full_name && p.full_name.trim()) || p.username);
      }
      groupName = names.filter(Boolean).sort().join(', ') || 'Group';
    }

    return { isGroup: true, groupName, groupAvatar };
  } catch (_) {
    return fallback;
  }
}

async function handleHttpRequest(req, res) {
  let pathname = '';
  try {
    pathname = new URL(req.url, `http://localhost:${PORT}`).pathname;
  } catch (_) {
    sendJson(res, 400, { ok: false, error: 'bad_url' });
    return;
  }

  try {
    if (pathname === '/pro/admin' || pathname.startsWith('/pro/admin/')) {
      await adminPlatformService.handleHttp(req, res, pathname, { requireAuthUser, readJsonBody, sendJson });
      return;
    }

    if (pathname === '/pro/health') {
      await proService.handleHttp(req, res, pathname, { requireAuthUser, readJsonBody, sendJson });
      return;
    }

    if (pathname === '/link-preview/resolve') {
      await linkPreviewApi.handleHttp(req, res, pathname, { requireAuthUser, readJsonBody, sendJson });
      return;
    }

    if (pathname === '/ice-servers') {
      await iceServerApi.handleHttp(req, res, pathname, { requireAuthUser, readJsonBody, sendJson });
      return;
    }

    if (req.method === 'POST' && pathname === '/auth') {
      try {
        const body = await readJsonBody(req, 64 * 1024);
        const result = await auth.exchange(body.idToken);
        if (result && result.supabaseId) {
          let st = null;
          try { st = await banGuard.checkFull(result.supabaseId, { force: true }); } catch (_) {}
          if ((st && st.banned) || banGuard.isKnownBanned(result.supabaseId)) {
            sendJson(res, 403, { ok: false, error: 'account_banned' });
            return;
          }
          if ((st && st.suspended) || banGuard.isSuspended(result.supabaseId)) {
            sendJson(res, 403, { ok: false, error: 'account_suspended' });
            return;
          }
          adminPlatformService.recordBridgeUser(result.supabaseId, result.uid);
        }
        sendJson(res, 200, result);
      } catch (err) {
        sendJson(res, 401, { error: err.message });
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/call-offer') {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      const url = new URL(req.url, `http://localhost:${PORT}`);
      const offerId = cleanId(url.searchParams.get('id') || url.searchParams.get('callId'));
      if (!offerId) {
        sendJson(res, 400, { ok: false, error: 'invalid_id' });
        return;
      }

      const now = Date.now();
      const pending = pendingOffers.get(offerId);
      let session = sessions.get(offerId);
      if (session && !session.offerSdp && pending && pending.offerSdp) {
        sessions.attachOfferSdp(offerId, pending.offerSdp);
        session = sessions.get(offerId);
      }

      if (!session && pending && pending.expiresAt <= now) {
        pendingOffers.delete(offerId);
        sendJson(res, 410, { ok: false, error: 'expired' });
        return;
      }

      const record = session || pending;
      if (!record) {
        sendJson(res, 404, { ok: false, error: 'not_found' });
        return;
      }
      if (record.from !== authInfo.userId && record.to !== authInfo.userId) {
        sendJson(res, 403, { ok: false, error: 'forbidden' });
        return;
      }

      if (session) {
        if (session.state === 'expired') {
          sendJson(res, 410, { ok: false, error: 'expired', state: 'expired' });
          return;
        }
        if (TERMINAL_STATES.has(session.state)) {
          sendJson(res, 409, { ok: false, error: session.state, state: session.state });
          return;
        }
      }

      const sdp = (session && session.offerSdp) || (pending && pending.offerSdp) || null;
      if (!sdp) {
        sendJson(res, 404, { ok: false, error: 'offer_not_found', state: session ? session.state : 'ringing' });
        return;
      }

      sendJson(res, 200, {
        ok: true,
        offerSdp: sdp,
        callId: offerId,
        callType: record.callType || 'audio',
        state: session ? session.state : 'ringing',
        expiresAt: session ? session.expiresAt : pending.expiresAt,
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/call-accept') {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      let body;
      try {
        body = await readJsonBody(req, 32 * 1024);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }
      const callId = cleanId(body.callId || body.offerId);
      if (!callId) {
        sendJson(res, 400, { ok: false, error: 'invalid_call_id' });
        return;
      }
      const deviceId = cleanStr(body.deviceId, 128);

      let resAccept = sessions.accept(callId, authInfo.userId, deviceId || undefined);
      if (resAccept.code === 404) {
        const callerId = cleanStr(body.callerId, 128);
        const expiresAt = Number(body.expiresAt);
        if (callerId && callerId !== authInfo.userId && Number.isFinite(expiresAt)) {
          const restored = sessions.restoreRinging({
            callId,
            from: callerId,
            to: authInfo.userId,
            expiresAt,
            callType: body.callType === 'video' ? 'video' : 'audio',
          });
          if (restored) {
            resAccept = sessions.accept(callId, authInfo.userId, deviceId || undefined);
          }
        }
      }

      if (!resAccept.ok) {
        sendJson(res, resAccept.code || 409, {
          ok: false,
          error: resAccept.error || 'cannot_accept',
          state: resAccept.session ? resAccept.session.state : null,
        });
        return;
      }

      const s = resAccept.session;
      extendPendingOffer(s.callId, 120_000);
      sendJson(res, 200, {
        ok: true,
        callId: s.callId,
        state: s.state,
        alreadyAccepted: !!resAccept.alreadyAccepted,
        expiresAt: s.expiresAt,
        callerId: s.from,
        callType: s.callType,
      });

      if (!resAccept.alreadyAccepted) {
        sendWsToUser(s.to, {
          type: 'call-dismiss',
          from: s.from,
          to: s.to,
          callId: s.callId,
          reason: 'answered_elsewhere',
          missed: false,
          deviceId: deviceId || undefined,
        });
        setImmediate(() => {
          backgroundTask('http-accept-elsewhere', sendCallEventSafe('accept-elsewhere', {
            type: 'call_answered_elsewhere',
            session: s,
            userIds: [s.to],
            ttl: '60s',
            rawJwt: authInfo.rawJwt,
            extra: { deviceId, peerId: s.from },
          }));
        });
      }
      return;
    }

    if ((req.method === 'GET' || req.method === 'POST') && pathname === '/call-status') {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      let callId = '';
      if (req.method === 'GET') {
        const url = new URL(req.url, `http://localhost:${PORT}`);
        callId = cleanId(url.searchParams.get('id') || url.searchParams.get('callId'));
      } else {
        try {
          const body = await readJsonBody(req, 16 * 1024);
          callId = cleanId(body.callId || body.id);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err.message });
          return;
        }
      }
      if (!callId) {
        sendJson(res, 400, { ok: false, error: 'invalid_call_id' });
        return;
      }

      const s = sessions.get(callId);
      if (s) {
        if (s.from !== authInfo.userId && s.to !== authInfo.userId) {
          sendJson(res, 403, { ok: false, error: 'forbidden' });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          known: true,
          callId: s.callId,
          state: s.state,
          callerId: s.from,
          calleeId: s.to,
          callType: s.callType,
          createdAt: s.createdAt,
          expiresAt: s.expiresAt,
          answeredAt: s.answeredAt,
          reason: s.reason,
          answerSdp: s.state === 'answered' ? (s.answerSdp || null) : null,
        });
        return;
      }

      const pending = pendingOffers.get(callId);
      if (pending && (pending.from === authInfo.userId || pending.to === authInfo.userId)) {
        sendJson(res, 200, {
          ok: true,
          known: true,
          callId,
          state: pending.expiresAt > Date.now() ? 'ringing' : 'expired',
          callerId: pending.from,
          calleeId: pending.to,
          callType: pending.callType,
          createdAt: pending.createdAt,
          expiresAt: pending.expiresAt,
        });
        return;
      }

      sendJson(res, 200, { ok: true, known: false, state: 'unknown', callId });
      return;
    }

    if (req.method === 'POST' && pathname === '/call-answer') {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      let body;
      try {
        body = await readJsonBody(req, 256 * 1024);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }
      const result = processAnswer({
        calleeId: authInfo.userId,
        targetCallerId: cleanStr(body.to, 128) || undefined,
        sdp: body.sdp,
        callId: body.callId,
        deviceId: body.deviceId,
        rawJwt: authInfo.rawJwt,
        calleeWs: null,
      });
      if (!result.ok) {
        sendJson(res, result.code || 400, { ok: false, error: result.error });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        callId: result.session.callId,
        state: result.session.state,
        alreadyAccepted: result.alreadyAccepted,
        delivered: result.callerWsDelivered,
      });
      return;
    }

    if (req.method === 'POST' && (pathname === '/call-reject' || pathname === '/call-end')) {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      const action = pathname === '/call-reject' ? 'reject' : 'end';
      let body;
      try {
        body = await readJsonBody(req, 32 * 1024);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }

      const ctx = closeCallSync({
        actorId: authInfo.userId,
        targetPeerId: cleanStr(body.to, 128) || undefined,
        callId: body.callId || body.offerId,
        action,
        reason: body.reason,
      });
      if (!ctx.ok) {
        sendJson(res, ctx.code || 400, { ok: false, error: ctx.error });
        return;
      }

      ctx.action = action;
      dispatchClosePush(ctx, authInfo.rawJwt);
      sendJson(res, 200, {
        ok: true,
        delivered: ctx.peerWsDelivered,
        state: ctx.s.state,
        callId: ctx.s.callId || null,
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/notify-message') {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      await handleNotifyMessage(req, res, authInfo);
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/presence')) {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      const url = new URL(req.url, `http://localhost:${PORT}`);
      const ids = (url.searchParams.get('ids') || '')
        .split(',')
        .map((id) => id.trim())
        .filter(Boolean)
        .slice(0, 200);

      const result = {};
      for (const id of ids) {
        const view = presenceView(id);
        if (view) result[id] = view;
      }
      sendJson(res, 200, { ok: true, presence: result });
      return;
    }

    if (
      req.method === 'POST' &&
      (pathname === '/presence/heartbeat' ||
        pathname === '/presence/offline' ||
        pathname === '/presence/hidden')
    ) {
      const authInfo = requireAuthUser(req, res);
      if (!authInfo) return;
      try {
        const body = await readJsonBody(req, 16 * 1024);
        if (pathname === '/presence/heartbeat') {
          touchPresence(authInfo.userId, true, typeof body.hidden === 'boolean' ? body.hidden : undefined);
        } else if (pathname === '/presence/offline') {
          touchPresence(authInfo.userId, false, typeof body.hidden === 'boolean' ? body.hidden : undefined);
        } else {
          touchPresence(authInfo.userId, true, !!body.hidden);
        }
        sendJson(res, 200, { ok: true });
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/push') {
      const secretHeader = req.headers['x-push-secret'];
      const hasSecret = safeSecretEqual(secretHeader, PUSH_SECRET);
      let authInfo = null;
      if (!hasSecret) {
        authInfo = requireAuthUser(req, res);
        if (!authInfo) return;
      }

      let body;
      try {
        body = await readJsonBody(req, 64 * 1024);
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
        return;
      }

      const rawType = body.data && typeof body.data.type === 'string' ? body.data.type : '';
      if (hasSecret) {
        const data = Object.assign({}, body.data || {});
        if (typeof body.title === 'string' && !data.senderName) data.senderName = body.title.slice(0, 120);
        if (typeof body.body === 'string' && !data.body) data.body = body.body.slice(0, 500);
        if (!data.type) data.type = rawType || 'message';

        if (body.token && typeof body.token === 'string') {
          const result = await firebase.sendData(body.token, data, {
            ttl: body.ttl || (data.type === 'call' ? '45s' : '3600s'),
            collapseKey: body.collapseKey,
          });
          sendJson(res, result.ok ? 200 : 502, result);
          return;
        }
        const userIds = Array.isArray(body.userIds) ? body.userIds.slice(0, 50) : [];
        if (!userIds.length) {
          sendJson(res, 400, { ok: false, error: 'missing_target' });
          return;
        }
        const result = await fanout.sendToUsers(userIds, data, { ttl: body.ttl || '3600s' });
        sendJson(res, 200, { ok: result.ok, pushed: result.okCount, failed: result.failCount });
        return;
      }

      // Non-secret Bearer callers may ONLY send message/test pushes to their OWN devices.
      const allowedTypes = new Set(['message', 'test']);
      if (rawType && !allowedTypes.has(rawType)) {
        sendJson(res, 403, { ok: false, error: 'forbidden_push_type' });
        return;
      }
      const token = typeof body.token === 'string' ? body.token.trim() : '';
      if (!token) {
        sendJson(res, 400, { ok: false, error: 'missing_token' });
        return;
      }
      const ownTokens = await supabase.getFcmTokens(authInfo.userId, authInfo.rawJwt);
      if (!ownTokens.includes(token)) {
        sendJson(res, 403, { ok: false, error: 'token_not_owned' });
        return;
      }
      const data = {
        type: allowedTypes.has(rawType) ? rawType : 'message',
        channel: 'nextlink_messages',
        senderName: String(body.title || 'Next Link').slice(0, 120),
        body: String(body.body || 'New message').slice(0, 500),
      };
      const result = await firebase.sendData(token, data, { ttl: '3600s' });
      sendJson(res, result.ok ? 200 : 502, { ok: result.ok });
      return;
    }

    sendJson(res, 200, { ok: true, service: 'nextlink-signaling' });
  } catch (err) {
    log('http error', pathname, err && err.message);
    sendJson(res, 500, { ok: false, error: 'internal_error' });
  }
}

function createRuntime() {
  const server = http.createServer(handleHttpRequest);
  const wss = new WebSocketServer({ server, maxPayload: MAX_WS_PAYLOAD });

  wss.on('connection', (ws, req) => {
    ws.isAlive = true;
    ws.userId = null;
    ws.token = null;
    ws.connId = crypto.randomUUID();
    ws.socketKey = null;
    ws.deviceId = '';
    ws.clientRole = 'default';

    try {
      // Identity is accepted only in the first `register` message so JWTs
      // never land in proxy/access logs as URL query strings.
      const url = new URL(req.url, `http://localhost:${PORT}`);
      ws.deviceId = cleanStr(url.searchParams.get('deviceId'), 128);
      ws.clientRole = cleanStr(url.searchParams.get('role'), 32) || 'default';
    } catch (_) {}

    ws.on('pong', () => { ws.isAlive = true; });

    ws.on('message', (raw) => {
      try {
        handleWsMessage(ws, raw);
      } catch (err) {
        log('ws handler error', (err && err.message) || String(err));
      }
    });

    ws.on('close', () => {
      const closedUserId = ws.userId;
      const res = pushRules.removeSocket(clients, ws);
      if (closedUserId && res.remainingForUser === 0 && !isOnline(closedUserId)) {
        touchPresence(closedUserId, false, undefined);
        orphanScheduler.schedule(closedUserId);
      }
    });

    ws.on('error', () => {});
  });

  const timers = [];
  timers.push(setInterval(() => {
    wss.clients.forEach((ws) => {
      if (ws.isAlive === false) {
        try { ws.terminate(); } catch (_) {}
        return;
      }
      ws.isAlive = false;
      try { ws.ping(); } catch (_) {}
    });
  }, 25_000));

  timers.push(setInterval(() => {
    const now = Date.now();
    for (const [id, offer] of pendingOffers) {
      if (offer.expiresAt < now) pendingOffers.delete(id);
    }
    for (const [id, record] of presence) {
      if (now - record.lastSeen > 24 * 60 * 60 * 1000) presence.delete(id);
    }
  }, 15_000));

  timers.push(setInterval(() => {
    try {
      const expired = sessions.sweepExpired(Date.now());
      for (const s of expired) {
        pendingOffers.delete(s.callId);
        sendWsToUser(s.to, {
          type: 'call-end',
          from: s.from,
          to: s.to,
          callId: s.callId,
          reason: 'expired',
          missed: true,
        });
        sendWsToUser(s.from, {
          type: 'call-end',
          from: s.to,
          to: s.from,
          callId: s.callId,
          reason: 'expired',
          missed: false,
        });

        backgroundTask('expiry-push', (async () => {
          const profile = await cachedProfile(s.from, null);
          const callerName = profile ? (profile.full_name || profile.username || '') : '';
          const callerAvatar = profile && profile.avatar_url ? profile.avatar_url : '';
          await Promise.all([
            sendCallEventSafe('expire-callee', {
              type: 'call_end',
              session: s,
              userIds: [s.to],
              ttl: '3600s',
              extra: {
                missed: true,
                reason: 'expired',
                peerId: s.from,
                callerName,
                callerAvatar,
              },
            }),
            sendCallEventSafe('expire-caller', {
              type: 'call_end',
              session: s,
              userIds: [s.from],
              ttl: '45s',
              extra: {
                missed: false,
                reason: 'expired',
                peerId: s.to,
                callerName,
                callerAvatar,
              },
            }),
          ]);
        })());
      }
    } catch (err) {
      log('sweep error', err && err.message);
    }
  }, 2_000));

  timers.push(setInterval(() => {
    banGuard.refreshAllBanned().catch(() => {});
  }, 30_000));

  const vanishSweeper = createVanishSweeper({ logger: log });
  vanishSweeper.start();
  proService.start();
  adminPlatformService.start();
  banGuard.refreshAllBanned().catch(() => {});

  for (const timer of timers) timer.unref();

  server.on('close', () => {
    for (const timer of timers) clearInterval(timer);
    orphanScheduler.stop();
    vanishSweeper.stop();
    proService.stop();
    adminPlatformService.stop();
  });

  return { server, wss, timers, vanishSweeper, proService, banGuard, adminPlatformService };
}

if (require.main === module) {
  const { server, wss } = createRuntime();
  server.listen(PORT, () => log('nextlink signaling listening on', PORT));

  process.on('SIGTERM', () => {
    log('shutting down');
    wss.clients.forEach((ws) => {
      try { ws.close(1001, 'server shutting down'); } catch (_) {}
    });
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5_000).unref();
  });
}

module.exports = {
  handleHttpRequest,
  createRuntime,
  sessions,
  closeCallSync,
  processAnswer,
  dispatchClosePush,
  banGuard,
  adminPlatformService,
  disconnectBannedUser,
  disconnectUserSockets,
};
