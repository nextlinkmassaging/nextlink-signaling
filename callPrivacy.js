'use strict';

/**
 * Privacy helpers for signaling/call logs and orphaned-session cleanup.
 * Pure functions keep tests offline; nothing here persists media, SDP, ICE
 * candidates, IP addresses, or tokens.
 */

const ORPHAN_SIGNALING_GRACE_MS = 15_000;
const MAX_LOG_LINE = 512;
const ACTIVE_STATES = new Set(['ringing', 'answered']);

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_RE = /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b/g;
const BEARER_RE = /(bearer\s+)[A-Za-z0-9._\-]+/gi;
const SECRET_RE = /("?(?:token|access_token|refresh_token|apikey|api_key|password|secret|credential)"?\s*[:=]\s*"?)[^"\s,;}]+/gi;
const SDP_ATTR_RE = /a=(?:fingerprint|candidate|ice-ufrag|ice-pwd):[^\r\n]+/gi;
const URL_QUERY_RE = /(https?:\/\/[^\s?#]+)\?[^\s"'<>]+/gi;

function maskIpAddresses(text) {
  return String(text || '').replace(IPV4_RE, '<ip>').replace(IPV6_RE, '<ip6>');
}

function scrubLogLine(line) {
  if (line === null || line === undefined) return '';
  let s = String(line);
  s = s.replace(BEARER_RE, '$1<redacted>');
  s = s.replace(SECRET_RE, '$1<redacted>');
  s = s.replace(SDP_ATTR_RE, '<sdp-attr>');
  // Strip URL query strings: ICE/TURN URLs can embed long-lived credentials.
  s = s.replace(URL_QUERY_RE, '$1?<redacted>');
  s = maskIpAddresses(s);
  return s.length > MAX_LOG_LINE ? s.slice(0, MAX_LOG_LINE) + '.' : s;
}

function sanitizeLogArg(arg) {
  if (arg === null || arg === undefined) return arg;
  if (typeof arg === 'string') return scrubLogLine(arg);
  if (typeof arg === 'number' || typeof arg === 'boolean') return arg;
  if (arg instanceof Error) return scrubLogLine(`${arg.name || 'Error'}: ${arg.message || ''}`);
  return '[object]';
}

function sdpLogSummary(sdp) {
  return sdp === null || sdp === undefined ? 'sdp=<none>' : `sdp=<redacted len=${String(sdp).length}>`;
}

function iceLogSummary(candidateSdp) {
  if (candidateSdp === null || candidateSdp === undefined) return 'ice=<none>';
  const m = /typ\s+(\w+)/i.exec(String(candidateSdp));
  return `ice=<redacted typ=${m ? m[1] : 'unknown'}>`;
}

function findActiveSessionsForUser(registry, userId, nowMs = Date.now()) {
  if (!registry || !userId) return [];
  const source = registry.sessions;
  if (!source || typeof source.values !== 'function') return [];
  const out = [];
  for (const raw of Array.from(source.values())) {
    if (!raw || (raw.from !== userId && raw.to !== userId)) continue;
    const live = typeof registry.get === 'function' ? registry.get(raw.callId, nowMs) : raw;
    if (live && ACTIVE_STATES.has(live.state)) out.push(live);
  }
  return out;
}

/**
 * Schedules an orphan close only after a user's last signaling socket closes.
 * A reconnect cancels the pending timer before it fires.
 */
function createOrphanScheduler(options = {}) {
  const registry = options.registry;
  const onOrphan = typeof options.onOrphan === 'function' ? options.onOrphan : () => {};
  const graceMs = Number.isFinite(options.graceMs) ? options.graceMs : ORPHAN_SIGNALING_GRACE_MS;
  const setTimer = options.setTimer || setTimeout;
  const clearTimer = options.clearTimer || clearTimeout;
  const nowFn = options.nowFn || (() => Date.now());
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const timers = new Map();

  function cancel(userId) {
    if (!userId) return false;
    const timer = timers.get(userId);
    if (!timer) return false;
    try { clearTimer(timer); } catch (_) {}
    timers.delete(userId);
    return true;
  }

  function schedule(userId) {
    if (!userId || timers.has(userId)) return false;
    if (findActiveSessionsForUser(registry, userId, nowFn()).length === 0) return false;
    const timer = setTimer(() => {
      timers.delete(userId);
      try {
        const active = findActiveSessionsForUser(registry, userId, nowFn());
        if (active.length > 0) onOrphan(userId, active);
      } catch (err) {
        logger('orphan_close_failed', scrubLogLine((err && err.message) || String(err)));
      }
    }, graceMs);
    if (timer && typeof timer.unref === 'function') timer.unref();
    timers.set(userId, timer);
    return true;
  }

  function stop() {
    for (const timer of timers.values()) {
      try { clearTimer(timer); } catch (_) {}
    }
    timers.clear();
  }

  return {
    schedule,
    cancel,
    stop,
    pendingCount: () => timers.size,
    hasPending: (userId) => timers.has(userId),
  };
}

module.exports = {
  ORPHAN_SIGNALING_GRACE_MS,
  ACTIVE_STATES,
  maskIpAddresses,
  scrubLogLine,
  sanitizeLogArg,
  sdpLogSummary,
  iceLogSummary,
  findActiveSessionsForUser,
  createOrphanScheduler,
};
