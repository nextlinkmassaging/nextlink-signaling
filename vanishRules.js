'use strict';

/**
 * Pure rules for Vanish Mode server-side sweeping.
 * Mirrors supabase/vanish_mode.sql: presence TTL 90 s, grace 60 s, sweep every 10 s.
 */

const GRACE_MS = 60_000;
const PRESENCE_TTL_MS = 90_000;
const HEARTBEAT_INTERVAL_MS = 25_000;
const SWEEP_INTERVAL_MS = 10_000;
const MAX_STORAGE_BATCH = 100;
const MAX_OBJECT_PATH = 1024;
const STORAGE_BUCKETS = new Set(['media', 'chat-files']);
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

const STORAGE_MARKERS = [
  { marker: 'storage://chat-files/', bucket: 'chat-files' },
  { marker: '/storage/v1/object/public/chat-files/', bucket: 'chat-files' },
  { marker: '/storage/v1/object/authenticated/chat-files/', bucket: 'chat-files' },
  { marker: '/storage/v1/object/sign/chat-files/', bucket: 'chat-files' },
  { marker: '/storage/v1/object/public/media/', bucket: 'media' },
  { marker: '/storage/v1/object/authenticated/media/', bucket: 'media' },
  { marker: '/storage/v1/object/sign/media/', bucket: 'media' },
];

function toMs(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  const parsed = Date.parse(String(value));
  return Number.isFinite(parsed) ? parsed : null;
}

function isDeviceActive(participant, nowMs, ttlMs = PRESENCE_TTL_MS) {
  if (!participant || typeof participant !== 'object') return false;
  if (participant.left_at !== null && participant.left_at !== undefined) return false;
  const lastSeen = toMs(participant.last_seen_at);
  if (lastSeen === null) return false;
  if (nowMs < lastSeen) return true;
  return nowMs - lastSeen <= ttlMs;
}

function activeUserIds(participants, nowMs, ttlMs = PRESENCE_TTL_MS) {
  const out = new Set();
  for (const p of participants || []) {
    if (isDeviceActive(p, nowMs, ttlMs) && p.user_id) out.add(String(p.user_id));
  }
  return out;
}

/**
 * @returns {{status: 'active'|'ending'|'ended', endsAtMs: number|null}}
 */
function evaluateSession({ status, endsAtMs, participants, nowMs, graceMs = GRACE_MS, ttlMs = PRESENCE_TTL_MS }) {
  const current = String(status || '').toLowerCase();
  if (current === 'ended') {
    return { status: 'ended', endsAtMs: endsAtMs == null ? null : endsAtMs };
  }
  if (activeUserIds(participants, nowMs, ttlMs).size > 0) {
    return { status: 'active', endsAtMs: null };
  }
  const parsedEnds = endsAtMs == null ? null : Number(endsAtMs);
  const deadline = Number.isFinite(parsedEnds) ? parsedEnds : nowMs + Math.max(0, graceMs);
  if (nowMs >= deadline) return { status: 'ended', endsAtMs: deadline };
  return { status: 'ending', endsAtMs: deadline };
}

function isSafeObjectPath(path) {
  if (typeof path !== 'string') return false;
  const p = path.trim();
  if (!p || p.length > MAX_OBJECT_PATH) return false;
  if (p.startsWith('/') || p.includes('..') || p.includes('//') || p.includes('\\')) return false;
  if (/[\u0000-\u001f\u007f]/.test(p)) return false;
  // Paths are bucket-relative; a leading bucket prefix would target the wrong object.
  if (p.startsWith('chat-files/') || p.startsWith('media/')) return false;
  return true;
}

/** Extracts { bucket, path } from a Supabase Storage URL referenced by a message/attachment. */
function parseStorageRef(url) {
  if (typeof url !== 'string' || !url) return null;
  for (const { marker, bucket } of STORAGE_MARKERS) {
    const idx = url.indexOf(marker);
    if (idx < 0) continue;
    let rest = url.slice(idx + marker.length);
    rest = rest.split('#')[0].split('?')[0].trim();
    if (!isSafeObjectPath(rest)) return null;
    return { bucket, path: rest };
  }
  return null;
}

/**
 * Groups sweep storage_objects rows into Map<sessionId, Map<bucket, string[]>>.
 * Skips malformed rows and deduplicates paths.
 */
function groupStorageObjects(rows) {
  const grouped = new Map();
  const seen = new Set();
  for (const row of rows || []) {
    if (!row || typeof row !== 'object') continue;
    const sessionId = typeof row.session_id === 'string' ? row.session_id.trim() : '';
    const bucket = typeof row.bucket_id === 'string' ? row.bucket_id.trim() : '';
    const path = typeof row.object_path === 'string' ? row.object_path.trim() : '';
    if (!sessionId || !UUID_RE.test(sessionId)) continue;
    if (!STORAGE_BUCKETS.has(bucket)) continue;
    if (!isSafeObjectPath(path)) continue;
    const dedupeKey = `${sessionId}\u0000${bucket}\u0000${path}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    let byBucket = grouped.get(sessionId);
    if (!byBucket) {
      byBucket = new Map();
      grouped.set(sessionId, byBucket);
    }
    let list = byBucket.get(bucket);
    if (!list) {
      list = [];
      byBucket.set(bucket, list);
    }
    list.push(path);
  }
  return grouped;
}

function chunk(list, size = MAX_STORAGE_BATCH) {
  const out = [];
  const step = Math.max(1, Number(size) || MAX_STORAGE_BATCH);
  for (let i = 0; i < (list || []).length; i += step) {
    out.push(list.slice(i, i + step));
  }
  return out;
}

module.exports = {
  GRACE_MS,
  PRESENCE_TTL_MS,
  HEARTBEAT_INTERVAL_MS,
  SWEEP_INTERVAL_MS,
  MAX_STORAGE_BATCH,
  MAX_OBJECT_PATH,
  STORAGE_BUCKETS,
  UUID_RE,
  toMs,
  isDeviceActive,
  activeUserIds,
  evaluateSession,
  isSafeObjectPath,
  parseStorageRef,
  groupStorageObjects,
  chunk,
};
