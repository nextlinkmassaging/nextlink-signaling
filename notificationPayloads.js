'use strict';

const GROUP_META_PREFIX = '__nextlink_group_meta__:';
const STORY_META_PREFIX = '__nextlink_story_meta__:';
const STORY_VIEW_PREFIX = '__nextlink_story_view__:';
const STORY_TEXT_MARKER = '__nextlink_story_text__';
const PRIVATE_FILE_SCHEME = 'storage://';

const MAX_MESSAGE_PREVIEW = 180;
const MAX_INLINE_SDP_BYTES = 2800;

function str(value, fallback = '') {
  if (value === undefined || value === null) return fallback;
  return String(value);
}

function cleanDisplayName(profile, fallback = 'Next Link') {
  const full = profile && typeof profile.full_name === 'string' ? profile.full_name.trim() : '';
  const user = profile && typeof profile.username === 'string' ? profile.username.trim() : '';
  return (full || user || fallback).slice(0, 120);
}

function isMetaOrSilentMessage(row) {
  if (!row || typeof row !== 'object') return true;
  if (row.deleted_for_everyone === true) return true;
  const content = typeof row.content === 'string' ? row.content : '';
  const mediaUrl = typeof row.media_url === 'string' ? row.media_url : '';
  if (content.startsWith(GROUP_META_PREFIX)) return true;
  if (content.startsWith(STORY_META_PREFIX)) return true;
  if (content.startsWith(STORY_TEXT_MARKER)) return true;
  if (mediaUrl.startsWith(STORY_VIEW_PREFIX)) return true;
  if (mediaUrl.startsWith(STORY_TEXT_MARKER)) return true;
  return false;
}

function isUsefulCaption(text) {
  if (!text || typeof text !== 'string') return false;
  const t = text.trim();
  if (!t || t.startsWith('__nextlink') || t.startsWith(PRIVATE_FILE_SCHEME)) return false;
  if (/^https?:\/\/\S+$/i.test(t)) return false;
  return true;
}

function messagePreview(row, maxLen = MAX_MESSAGE_PREVIEW) {
  const type = str(row && row.type, 'text');
  const content = row && typeof row.content === 'string' ? row.content.trim() : '';
  let text;
  switch (type) {
    case 'image':
      text = isUsefulCaption(content) ? `Photo: ${content}` : 'Photo';
      break;
    case 'video':
      text = isUsefulCaption(content) ? `Video: ${content}` : 'Video';
      break;
    case 'voice':
      text = 'Voice message';
      break;
    case 'audio':
      text = isUsefulCaption(content) ? `Audio: ${content}` : 'Audio';
      break;
    case 'file':
    case 'document': {
      const fileName = row && typeof row.file_name === 'string' ? row.file_name.trim() : '';
      text = fileName ? `File: ${fileName}` : 'File';
      break;
    }
    default:
      text = isUsefulCaption(content) ? content : 'New message';
      break;
  }
  const cleaned = text.replace(/\s+/g, ' ').trim() || 'New message';
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1).trimEnd()}…` : cleaned;
}

function sentAtMillis(row, nowMs) {
  if (row && row.created_at) {
    const parsed = Date.parse(row.created_at);
    if (Number.isFinite(parsed)) return String(parsed);
  }
  return String(typeof nowMs === 'number' ? nowMs : Date.now());
}

function isVanishMessage(message) {
  return !!message && (message.is_vanish === true || message.is_vanish === 'true');
}

/** Notification preview for vanish messages never exposes body/caption/file name. */
function vanishMessagePreview(senderProfile) {
  return `${cleanDisplayName(senderProfile, 'Next Link')} sent a disappearing message`;
}

function buildMessageFcmData({ message, senderProfile, isGroup, groupName, groupAvatar, nowMs }) {
  const groupTitle = isGroup
    ? (typeof groupName === 'string' && groupName.trim() ? groupName.trim().slice(0, 120) : 'Group')
    : '';
  const vanish = isVanishMessage(message);
  const data = {
    type: 'message',
    channel: 'nextlink_messages',
    messageId: str(message.id),
    conversationId: str(message.conversation_id),
    senderId: str(message.sender_id),
    senderName: cleanDisplayName(senderProfile, 'Next Link'),
    senderAvatar: str(senderProfile && senderProfile.avatar_url),
    body: vanish ? vanishMessagePreview(senderProfile) : messagePreview(message),
    isGroup: isGroup ? 'true' : 'false',
    groupName: groupTitle,
    groupAvatar: isGroup && typeof groupAvatar === 'string' ? groupAvatar.trim() : '',
    messageType: str(message.type, 'text'),
    sentAt: sentAtMillis(message, nowMs),
  };
  if (vanish) data.vanish = 'true';
  return data;
}

function buildCallOfferFcmData({ session, callerProfile, nowMs }) {
  const data = {
    type: 'call',
    channel: 'nextlink_calls',
    callId: str(session.callId),
    offerId: str(session.offerId || session.callId),
    callerId: str(session.from),
    callerName: cleanDisplayName(callerProfile, 'Next Link'),
    callerAvatar: str(callerProfile && callerProfile.avatar_url),
    callType: session.callType === 'video' ? 'video' : 'audio',
    sentAt: str(session.createdAt || (nowMs || Date.now())),
    expiresAt: str(session.expiresAt),
  };
  const sdp = session.offerSdp;
  if (typeof sdp === 'string' && sdp.length > 0 && Buffer.byteLength(sdp, 'utf8') <= MAX_INLINE_SDP_BYTES) {
    data.offerSdp = sdp;
  }
  return data;
}

function isMissedFlag(value) {
  return value === true || value === 'true';
}

function buildCallEventFcmData(type, session, extra = {}, nowMs) {
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  const isMissed = type === 'missed_call' || isMissedFlag(extra.missed);
  const data = {
    type,
    channel: isMissed ? 'nextlink_missed_calls' : 'nextlink_calls',
    callId: str(session && session.callId),
    offerId: str(session && (session.offerId || session.callId)),
    callerId: str(session && session.from),
    callerName: str(extra.callerName) || 'Next Link',
    callerAvatar: str(extra.callerAvatar),
    peerId: str(extra.peerId),
    callType: str(session && session.callType, 'audio'),
    sentAt: str(now),
  };
  if (session && session.expiresAt) data.expiresAt = str(session.expiresAt);
  if (extra.reason) data.reason = str(extra.reason).slice(0, 40);
  if (type === 'missed_call' || typeof extra.missed === 'boolean' || extra.missed === 'true' || extra.missed === 'false') {
    data.missed = isMissed ? 'true' : 'false';
  }
  if (extra.deviceId) data.deviceId = str(extra.deviceId).slice(0, 128);
  return data;
}

function parseGroupMetaContent(content) {
  if (typeof content !== 'string' || !content.startsWith(GROUP_META_PREFIX)) return null;
  try {
    const parsed = JSON.parse(content.slice(GROUP_META_PREFIX.length));
    if (!parsed || typeof parsed !== 'object') return null;
    return {
      name: typeof parsed.name === 'string' ? parsed.name.trim() : '',
      photoUrl: typeof parsed.photoUrl === 'string' ? parsed.photoUrl.trim() : '',
    };
  } catch (_) {
    return null;
  }
}

function ttlSecondsUntil(expiresAt, nowMs, maxSeconds = 45, minSeconds = 1) {
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  const remainingSec = Math.ceil((Number(expiresAt) - now) / 1000);
  if (!Number.isFinite(remainingSec)) return `${maxSeconds}s`;
  const clamped = Math.min(maxSeconds, Math.max(minSeconds, remainingSec));
  return `${clamped}s`;
}

module.exports = {
  GROUP_META_PREFIX,
  STORY_META_PREFIX,
  STORY_VIEW_PREFIX,
  STORY_TEXT_MARKER,
  MAX_MESSAGE_PREVIEW,
  MAX_INLINE_SDP_BYTES,
  isMetaOrSilentMessage,
  messagePreview,
  isVanishMessage,
  vanishMessagePreview,
  buildMessageFcmData,
  buildCallOfferFcmData,
  buildCallEventFcmData,
  ttlSecondsUntil,
  isMissedFlag,
  cleanDisplayName,
  parseGroupMetaContent,
};
