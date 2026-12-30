'use strict';

/**
 * In-memory authoritative call session registry for the signaling dyno.
 *
 * Owns short-lived ring/accept/decline/cancel/expiry state so late accepts,
 * double answers from two devices, stale cancels and ghost WS replays are
 * rejected deterministically. SDP lives in memory only and is cleared once
 * a call closes or expires. answerSdp is retained briefly on answered sessions
 * (max 120s) solely for caller /call-status polling and wiped on close/expiry.
 */

const CALL_STATES = Object.freeze({
  RINGING: 'ringing',
  ANSWERED: 'answered',
  DECLINED: 'declined',
  CANCELLED: 'cancelled',
  ENDED: 'ended',
  EXPIRED: 'expired',
});

const TERMINAL_STATES = new Set([
  CALL_STATES.DECLINED,
  CALL_STATES.CANCELLED,
  CALL_STATES.ENDED,
  CALL_STATES.EXPIRED,
]);

const VALID_ID = /^[A-Za-z0-9_-]{1,128}$/;

function cleanId(value) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return VALID_ID.test(trimmed) ? trimmed : '';
}

class CallSessionRegistry {
  constructor(options = {}) {
    this.ttlMs = options.ttlMs || 45_000;
    this.retentionMs = options.retentionMs || 180_000;
    this.maxSessions = options.maxSessions || 4_000;
    this.answeredMaxAgeMs = options.answeredMaxAgeMs || 6 * 60 * 60 * 1000;
    this.now = options.now || (() => Date.now());
    this.sessions = new Map();
    this.lastPruneAt = 0;
  }

  _clone(session) {
    return session ? { ...session } : null;
  }

  _expireIfNeeded(session, now) {
    if (session.state === CALL_STATES.RINGING && now >= session.expiresAt) {
      session.state = CALL_STATES.EXPIRED;
      session.reason = 'expired';
      session.endedAt = session.expiresAt;
      session.endedBy = null;
      session.expiryNotified = false;
      session.offerSdp = null;
      return true;
    }
    return false;
  }

  _prune(now) {
    if (now - this.lastPruneAt < 5_000 && this.sessions.size < this.maxSessions) return;
    this.lastPruneAt = now;
    for (const [id, session] of this.sessions) {
      this._expireIfNeeded(session, now);
      if (
        session.state === CALL_STATES.ANSWERED &&
        session.answeredAt &&
        now - session.answeredAt > this.answeredMaxAgeMs
      ) {
        session.state = CALL_STATES.ENDED;
        session.reason = 'stale_timeout';
        session.endedAt = now;
        session.offerSdp = null;
        session.answerSdp = null;
      }
      if (
        session.state === CALL_STATES.ANSWERED &&
        session.answeredAt &&
        now - session.answeredAt > 300_000
      ) {
        session.offerSdp = null;
      }
      if (
        session.state === CALL_STATES.ANSWERED &&
        session.answeredAt &&
        now - session.answeredAt > 120_000
      ) {
        session.answerSdp = null;
      }
      if (TERMINAL_STATES.has(session.state)) {
        const endedAt = session.endedAt || session.answeredAt || session.createdAt;
        const unnotifiedExpiry =
          session.state === CALL_STATES.EXPIRED && session.expiryNotified === false;
        if (!unnotifiedExpiry && now - endedAt > this.retentionMs) {
          this.sessions.delete(id);
        }
      }
    }
    if (this.sessions.size > this.maxSessions) {
      const entries = Array.from(this.sessions.entries()).sort((a, b) => {
        const ta = TERMINAL_STATES.has(a[1].state) ? 0 : 1;
        const tb = TERMINAL_STATES.has(b[1].state) ? 0 : 1;
        if (ta !== tb) return ta - tb;
        return a[1].createdAt - b[1].createdAt;
      });
      let excess = this.sessions.size - this.maxSessions;
      for (const [id, entry] of entries) {
        if (excess <= 0) break;
        const unnotifiedExpiry =
          entry.state === CALL_STATES.EXPIRED && entry.expiryNotified === false;
        if (unnotifiedExpiry) continue;
        this.sessions.delete(id);
        excess -= 1;
      }
    }
  }

  createOrGet(input) {
    const now = typeof input.nowMs === 'number' ? input.nowMs : this.now();
    this._prune(now);

    const callId = cleanId(input.callId);
    const from = typeof input.from === 'string' ? input.from.trim() : '';
    const to = typeof input.to === 'string' ? input.to.trim() : '';
    if (!callId || !from || !to || from === to) {
      return { ok: false, code: 400, error: 'invalid_call' };
    }

    const existing = this.sessions.get(callId);
    if (existing) {
      if (existing.from !== from) {
        return { ok: false, code: 403, error: 'forbidden', session: this._clone(existing) };
      }
      this._expireIfNeeded(existing, now);
      if (existing.state !== CALL_STATES.RINGING) {
        return {
          ok: false,
          code: 409,
          error: existing.state === CALL_STATES.EXPIRED ? 'expired' : existing.state,
          state: existing.state,
          session: this._clone(existing),
        };
      }
      if (
        typeof input.offerSdp === 'string' &&
        input.offerSdp.length > 0 &&
        input.offerSdp.length <= 200_000
      ) {
        existing.offerSdp = input.offerSdp;
      }
      return { ok: true, created: false, session: this._clone(existing) };
    }

    const offerSdp =
      typeof input.offerSdp === 'string' && input.offerSdp.length <= 200_000
        ? input.offerSdp
        : null;
    const session = {
      callId,
      offerId: callId,
      from,
      to,
      callType: input.callType === 'video' ? 'video' : 'audio',
      state: CALL_STATES.RINGING,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      answeredAt: null,
      answeredByDevice: null,
      endedAt: null,
      endedBy: null,
      reason: null,
      offerSdp,
      answerSdp: null,
      expiryNotified: true,
    };
    this.sessions.set(callId, session);
    return { ok: true, created: true, session: this._clone(session) };
  }

  restoreRinging(input, nowMs) {
    const now = typeof nowMs === 'number' ? nowMs : this.now();
    const callId = cleanId(input.callId);
    const from = typeof input.from === 'string' ? input.from.trim() : '';
    const to = typeof input.to === 'string' ? input.to.trim() : '';
    const expiresAt = Number(input.expiresAt);
    if (!callId || !from || !to || from === to) return null;
    if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt - now > this.ttlMs + 5_000) {
      return null;
    }
    this._prune(now);
    const existing = this.sessions.get(callId);
    if (existing) return this._clone(existing);

    const session = {
      callId,
      offerId: callId,
      from,
      to,
      callType: input.callType === 'video' ? 'video' : 'audio',
      state: CALL_STATES.RINGING,
      createdAt: now,
      expiresAt,
      answeredAt: null,
      answeredByDevice: null,
      endedAt: null,
      endedBy: null,
      reason: null,
      offerSdp: null,
      answerSdp: null,
      expiryNotified: true,
    };
    this.sessions.set(callId, session);
    return this._clone(session);
  }

  recordAnswerSdp(callId, sdp) {
    const session = this.sessions.get(callId);
    if (
      session &&
      session.state === CALL_STATES.ANSWERED &&
      typeof sdp === 'string' &&
      sdp.length > 0 &&
      sdp.length <= 200_000
    ) {
      session.answerSdp = sdp;
      return true;
    }
    return false;
  }

  attachOfferSdp(callId, offerSdp) {
    const session = this.sessions.get(callId);
    if (
      session &&
      (session.state === CALL_STATES.RINGING || session.state === CALL_STATES.ANSWERED) &&
      typeof offerSdp === 'string' &&
      offerSdp.length <= 200_000
    ) {
      session.offerSdp = offerSdp;
    }
  }

  get(callId, nowMs) {
    const now = typeof nowMs === 'number' ? nowMs : this.now();
    const session = this.sessions.get(callId);
    if (!session) return null;
    this._expireIfNeeded(session, now);
    return this._clone(session);
  }

  findActiveBetween(a, b, nowMs) {
    const now = typeof nowMs === 'number' ? nowMs : this.now();
    if (!a || !b || a === b) return null;
    let best = null;
    for (const session of this.sessions.values()) {
      const pairMatch =
        (session.from === a && session.to === b) || (session.from === b && session.to === a);
      if (!pairMatch) continue;
      this._expireIfNeeded(session, now);
      if (TERMINAL_STATES.has(session.state)) continue;
      if (!best || session.createdAt > best.createdAt) best = session;
    }
    return this._clone(best);
  }

  isAuthorizedParticipant(callId, userId) {
    const session = this.sessions.get(callId);
    if (!session) return false;
    return session.from === userId || session.to === userId;
  }

  accept(callId, userId, deviceId, nowMs) {
    const now = typeof nowMs === 'number' ? nowMs : this.now();
    this._prune(now);
    const session = this.sessions.get(callId);
    if (!session) return { ok: false, code: 404, error: 'not_found', session: null };

    if (session.to !== userId) {
      return { ok: false, code: 403, error: 'forbidden', session: this._clone(session) };
    }

    this._expireIfNeeded(session, now);

    if (session.state === CALL_STATES.ANSWERED) {
      const device = typeof deviceId === 'string' ? deviceId : '';
      if (device && session.answeredByDevice && device === session.answeredByDevice) {
        return { ok: true, code: 200, alreadyAccepted: true, session: this._clone(session) };
      }
      return {
        ok: false,
        code: 409,
        error: 'already_answered',
        session: this._clone(session),
      };
    }

    if (session.state !== CALL_STATES.RINGING || now >= session.expiresAt) {
      this._expireIfNeeded(session, now);
      const code = session.state === CALL_STATES.EXPIRED ? 410 : 409;
      const error = session.state === CALL_STATES.EXPIRED ? 'expired' : session.state;
      return { ok: false, code, error, session: this._clone(session) };
    }

    session.state = CALL_STATES.ANSWERED;
    session.answeredAt = now;
    session.answeredByDevice =
      typeof deviceId === 'string' && deviceId.trim() ? deviceId.trim().slice(0, 128) : null;
    return { ok: true, code: 200, alreadyAccepted: false, session: this._clone(session) };
  }

  close(callId, actorId, action, nowMs) {
    const now = typeof nowMs === 'number' ? nowMs : this.now();
    const session = this.sessions.get(callId);
    if (!session) return { ok: false, code: 404, error: 'not_found', session: null };

    if (session.from !== actorId && session.to !== actorId) {
      return { ok: false, code: 403, error: 'forbidden', session: this._clone(session) };
    }

    this._expireIfNeeded(session, now);
    const previousState = session.state;

    if (TERMINAL_STATES.has(session.state)) {
      return { ok: true, code: 200, changed: false, previousState, session: this._clone(session) };
    }

    session.endedAt = now;
    session.endedBy = actorId;
    session.offerSdp = null;
    session.answerSdp = null;

    if (previousState === CALL_STATES.ANSWERED) {
      session.state = CALL_STATES.ENDED;
      session.reason = 'ended';
    } else if (action === 'reject' && actorId === session.to) {
      session.state = CALL_STATES.DECLINED;
      session.reason = 'rejected';
    } else if (action === 'expire') {
      session.state = CALL_STATES.EXPIRED;
      session.reason = 'expired';
      session.expiryNotified = false;
    } else {
      session.state = CALL_STATES.CANCELLED;
      session.reason = actorId === session.from ? 'caller_cancelled' : 'ended_before_answer';
    }

    return { ok: true, code: 200, changed: true, previousState, session: this._clone(session) };
  }

  sweepExpired(nowMs) {
    const now = typeof nowMs === 'number' ? nowMs : this.now();
    this._prune(now);
    const expired = [];
    for (const session of this.sessions.values()) {
      this._expireIfNeeded(session, now);
      if (session.state === CALL_STATES.EXPIRED && session.expiryNotified === false) {
        session.expiryNotified = true;
        expired.push(this._clone(session));
      }
    }
    return expired;
  }
}

module.exports = { CallSessionRegistry, CALL_STATES, TERMINAL_STATES, cleanId };
