'use strict';

/**
 * Pure rules for multi-socket registry, close push fan-out and answer dedup.
 * Kept free of top-level side effects so offline tests never load server/index.js.
 */

function cleanPart(value, maxLen = 128) {
  return typeof value === 'string' ? value.trim().slice(0, maxLen) : '';
}

/**
 * Same physical device + same client role reconnects replace ONLY that slot.
 * CallService ('service') and CallActivity ('activity') coexist on one device,
 * and two phones/tablets with distinct deviceIds coexist for one user.
 */
function socketKeyFor({ deviceId, clientRole, connId } = {}) {
  const dev = cleanPart(deviceId, 128);
  const role = cleanPart(clientRole, 32) || 'default';
  const conn = cleanPart(connId, 64) || 'anon';
  if (dev) return `${dev}:${role}`;
  return `conn:${conn}:${role}`;
}

function registerSocket(clientsMap, ws, userId, socketKey) {
  if (!clientsMap || !ws || !userId || !socketKey) {
    return { ok: false, replaced: null };
  }
  let userMap = clientsMap.get(userId);
  if (!userMap || typeof userMap.get !== 'function') {
    userMap = new Map();
    clientsMap.set(userId, userMap);
  }
  const previous = userMap.get(socketKey) || null;
  userMap.set(socketKey, ws);
  ws.userId = userId;
  ws.socketKey = socketKey;
  const replaced = previous && previous !== ws ? previous : null;
  if (replaced) {
    try { replaced.close(4000, 'replaced by new connection'); } catch (_) {}
  }
  return { ok: true, replaced, socketsForUser: userMap.size };
}

function removeSocket(clientsMap, ws) {
  if (!clientsMap || !ws || !ws.userId) return { removed: false, remainingForUser: 0 };
  const userMap = clientsMap.get(ws.userId);
  if (!userMap || typeof userMap.get !== 'function') {
    return { removed: false, remainingForUser: 0 };
  }
  // Only delete if this exact socket instance still occupies the slot; a stale
  // 'close' event from an already-replaced socket must never evict its successor.
  let removed = false;
  if (ws.socketKey && userMap.get(ws.socketKey) === ws) {
    userMap.delete(ws.socketKey);
    removed = true;
  }
  const remainingForUser = userMap.size;
  if (remainingForUser === 0) clientsMap.delete(ws.userId);
  return { removed, remainingForUser };
}

function hasOpenSocket(clientsMap, userId, openState = 1) {
  const userMap = clientsMap && clientsMap.get(userId);
  if (!userMap || typeof userMap.values !== 'function') return false;
  for (const ws of userMap.values()) {
    if (ws && ws.readyState === openState) return true;
  }
  return false;
}

/**
 * Decides which FCM close events to fan out after a session close attempt.
 * Caller cancelling while ringing NEVER produces a missed-call notification.
 */
function computeClosePushPlan({ actorIsCaller, wasRinging, action, reason, changed }) {
  const cleanReason = cleanPart(reason, 40);
  const plan = [];

  if (wasRinging) {
    if (action === 'reject') {
      plan.push({
        target: actorIsCaller ? 'callee' : 'caller',
        type: 'call_rejected',
        ttl: '60s',
        extra: { missed: false, reason: cleanReason || 'rejected' },
      });
      plan.push({
        target: 'actorOtherDevices',
        type: 'call_dismiss',
        ttl: '60s',
        extra: { missed: false, reason: 'declined' },
      });
      return plan;
    }

    if (actorIsCaller) {
      plan.push({
        target: 'callee',
        type: 'call_dismiss',
        ttl: '60s',
        extra: { missed: false, reason: cleanReason || 'caller_cancelled' },
      });
      plan.push({
        target: 'actorOtherDevices',
        type: 'call_dismiss',
        ttl: '60s',
        extra: { missed: false, reason: cleanReason || 'caller_cancelled' },
      });
      return plan;
    }

    plan.push({
      target: 'caller',
      type: 'call_end',
      ttl: '45s',
      extra: { missed: false, reason: cleanReason || 'ended' },
    });
    plan.push({
      target: 'actorOtherDevices',
      type: 'call_dismiss',
      ttl: '60s',
      extra: { missed: false, reason: cleanReason || 'ended' },
    });
    return plan;
  }

  if (!changed) return plan;

  plan.push({
    target: actorIsCaller ? 'callee' : 'caller',
    type: 'call_end',
    ttl: '45s',
    extra: { missed: false, reason: cleanReason && cleanReason !== 'caller_cancelled' ? cleanReason : 'ended' },
  });
  plan.push({
    target: 'actorOtherDevices',
    type: 'call_dismiss',
    ttl: '60s',
    extra: { missed: false, reason: 'ended' },
  });
  return plan;
}

function isDuplicateAnswerForDevice(session, deviceId) {
  if (!session || session.state !== 'answered') return false;
  const device = cleanPart(deviceId, 128);
  if (!device) return false;
  return !!session.answeredByDevice && session.answeredByDevice === device;
}

/**
 * Bounded TTL dedupe for /notify-message so retries cannot push twice.
 */
class MessageDedupe {
  constructor(options = {}) {
    this.maxEntries = options.maxEntries || 10_000;
    this.ttlMs = options.ttlMs || 2 * 60 * 60 * 1000;
    this.map = new Map();
  }

  _prune(nowMs) {
    for (const [id, at] of this.map) {
      if (nowMs - at >= this.ttlMs) this.map.delete(id);
    }
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }

  has(id, nowMs = Date.now()) {
    if (!id) return false;
    this._prune(nowMs);
    const at = this.map.get(id);
    if (at == null) return false;
    if (nowMs - at >= this.ttlMs) {
      this.map.delete(id);
      return false;
    }
    return true;
  }

  mark(id, nowMs = Date.now()) {
    if (!id) return false;
    this._prune(nowMs);
    const at = this.map.get(id);
    if (at != null && nowMs - at < this.ttlMs) return false;
    if (this.map.has(id)) this.map.delete(id);
    this.map.set(id, nowMs);
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
    return true;
  }

  unmark(id) {
    if (id) this.map.delete(id);
  }
}

module.exports = {
  socketKeyFor,
  registerSocket,
  removeSocket,
  hasOpenSocket,
  computeClosePushPlan,
  isDuplicateAnswerForDevice,
  MessageDedupe,
};
