'use strict';

/**
 * Smart Link Preview Core — pure/SSRF-guarded metadata resolver with official no-auth oEmbed
 * and Open Graph / Twitter Card / <title> extraction.
 *
 * No third-party dependencies (uses Node global fetch + injected dns lookup for testability).
 * Never fabricates thumbnails or titles: on private/blocked/unreachable content it returns a
 * clean fallback card (platform label / domain + original URL, image_url = null).
 */

const MAX_URL_LENGTH = 2048;
const MAX_HTML_BYTES = 512 * 1024;
const MAX_OEMBED_BYTES = 128 * 1024;
const DEFAULT_TIMEOUT_MS = 6500;
const DEFAULT_MAX_REDIRECTS = 4;
const DEFAULT_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours (configurable via LINK_PREVIEW_CACHE_TTL_MS)
const FAILURE_CACHE_TTL_MS = 2 * 60 * 1000;
const MAX_CACHE_ENTRIES = 1000;
const MAX_REDIRECT_HOPS_PLATFORM = 'Too many redirects';

const ALLOWED_PORTS = new Set(['', '80', '443']);
const BLOCKED_HOST_SUFFIXES = ['.local', '.localhost', '.internal', '.home', '.lan', '.corp'];

function normalizeUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_URL_LENGTH) return null;
  let u;
  try {
    u = new URL(trimmed.startsWith('www.') ? `https://${trimmed}` : trimmed);
  } catch (_) {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (u.username || u.password) return null;
  u.hash = '';
  const host = u.hostname.toLowerCase();
  const port = u.port && !((u.protocol === 'http:' && u.port === '80') || (u.protocol === 'https:' && u.port === '443'))
    ? `:${u.port}`
    : '';
  const protocol = u.protocol.toLowerCase();
  let pathname = u.pathname || '/';
  if (pathname.length > 1 && pathname.endsWith('/')) pathname = pathname.slice(0, -1);

  const tracking = new Set([
    'fbclid', 'igshid', 'igsh', 'si', 'feature', 'mibextid', 'rdid', 'share_url'
  ]);
  const kept = [];
  for (const [k, v] of u.searchParams.entries()) {
    const kl = k.toLowerCase();
    if (tracking.has(kl) || kl.startsWith('utm_')) continue;
    kept.push([k, v]);
  }
  kept.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const qs = kept.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
  const out = `${protocol}//${host}${port}${pathname}${qs ? `?${qs}` : ''}`;
  return out.length <= MAX_URL_LENGTH ? out : null;
}

function classifyPlatform(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch (_) { return { platform: 'website', platformLabel: 'Website', domain: '' }; }
  const host = (u.hostname || '').toLowerCase().replace(/^www\./, '');
  const p = (u.pathname || '').toLowerCase();

  if (host === 'youtu.be') {
    return { platform: 'youtube', platformLabel: 'YouTube', domain: host };
  }
  if (host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtube-nocookie.com') {
    if (p.startsWith('/shorts/')) return { platform: 'youtube_shorts', platformLabel: 'YouTube Shorts', domain: host };
    return { platform: 'youtube', platformLabel: 'YouTube', domain: host };
  }
  if (host === 'tiktok.com' || host.endsWith('.tiktok.com')) {
    return { platform: 'tiktok', platformLabel: 'TikTok', domain: host };
  }
  if (host === 'x.com' || host.endsWith('.x.com') || host === 'twitter.com' || host.endsWith('.twitter.com')) {
    return { platform: 'x', platformLabel: 'X (Twitter)', domain: host };
  }
  if (host === 'instagram.com' || host.endsWith('.instagram.com')) {
    if (p.includes('/reel/') || p.includes('/reels/')) {
      return { platform: 'instagram_reel', platformLabel: 'Instagram Reel', domain: host };
    }
    return { platform: 'instagram', platformLabel: 'Instagram', domain: host };
  }
  if (host === 'fb.watch' || host === 'facebook.com' || host.endsWith('.facebook.com')) {
    if (host === 'fb.watch' || p.includes('/reel/') || p.includes('/reels/')) {
      return { platform: 'facebook_reel', platformLabel: 'Facebook Reel', domain: host };
    }
    if (p.includes('/videos/') || p.startsWith('/watch') || p.includes('/video.php')) {
      return { platform: 'facebook_video', platformLabel: 'Facebook Video', domain: host };
    }
    return { platform: 'facebook', platformLabel: 'Facebook', domain: host };
  }
  return { platform: 'website', platformLabel: 'Website', domain: host };
}

function extractYouTubeId(urlStr) {
  try {
    const u = new URL(urlStr);
    const host = u.hostname.toLowerCase().replace(/^www\./, '');
    const segs = u.pathname.split('/').filter(Boolean);
    let id = null;
    if (host === 'youtu.be') id = segs[0];
    else if (host.endsWith('youtube.com') || host.endsWith('youtube-nocookie.com')) {
      const head = (segs[0] || '').toLowerCase();
      if (['shorts', 'embed', 'live', 'v'].includes(head)) id = segs[1];
      else id = u.searchParams.get('v');
    }
    return id && /^[A-Za-z0-9_-]{6,15}$/.test(id) ? id : null;
  } catch (_) {
    return null;
  }
}

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const v = Number(part);
    if (v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

function inCidr4(n, baseStr, prefix) {
  const base = ipv4ToInt(baseStr);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((n & mask) >>> 0) === ((base & mask) >>> 0);
}

function ipv6ToBigInt(ip) {
  let addr = ip.toLowerCase().split('%')[0];
  if (!addr.includes(':')) return null;
  // IPv4-mapped or mixed tail
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = ipv4ToInt(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const tailParts = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - head.length - tailParts.length;
  if (halves.length === 1 && head.length !== 8) return null;
  if (missing < 0) return null;
  const groups = [...head, ...new Array(missing).fill('0'), ...tailParts];
  if (groups.length !== 8) return null;
  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out = (out << 16n) + BigInt(parseInt(g, 16));
  }
  return out;
}

function isPrivateOrReservedIp(ip) {
  if (typeof ip !== 'string' || !ip) return true;
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  const n4 = ipv4ToInt(clean);
  if (n4 !== null) {
    const ranges = [
      ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
      ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
      ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
      ['224.0.0.0', 4], ['240.0.0.0', 4]
    ];
    return ranges.some(([b, p]) => inCidr4(n4, b, p));
  }
  const n6 = ipv6ToBigInt(clean);
  if (n6 === null) return true; // fail closed on unparseable IP strings
  const in6 = (baseStr, prefix) => {
    const base = ipv6ToBigInt(baseStr);
    const shift = BigInt(128 - prefix);
    return (n6 >> shift) === (base >> shift);
  };
  // IPv4-mapped ::ffff:0:0/96 -> re-check embedded v4
  if (in6('::ffff:0:0', 96)) {
    const low32 = Number(n6 & 0xffffffffn) >>> 0;
    const ipStr = [(low32 >>> 24) & 255, (low32 >>> 16) & 255, (low32 >>> 8) & 255, low32 & 255].join('.');
    return isPrivateOrReservedIp(ipStr);
  }
  if (n6 === 0n || n6 === 1n) return true; // :: and ::1
  return (
    in6('fc00::', 7) ||   // ULA
    in6('fe80::', 10) ||  // link-local
    in6('ff00::', 8) ||   // multicast
    in6('2001:db8::', 32) || // documentation
    in6('2001::', 32)     // Teredo tunneling can embed private addresses
  );
}

function isHostnameObviouslyLocal(hostname) {
  const h = (hostname || '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h === 'metadata.google.internal' || h === 'metadata') return true;
  if (BLOCKED_HOST_SUFFIXES.some((s) => h.endsWith(s))) return true;
  // Single-label names (e.g. http://intranet/) are internal names, not public DNS names.
  if (!h.includes(':') && ipv4ToInt(h) === null && !h.includes('.')) return true;
  return false;
}

async function validateUrlTarget(rawUrl, lookupImpl) {
  const normalized = normalizeUrl(rawUrl);
  if (!normalized) return { ok: false, reason: 'invalid_url' };
  const u = new URL(normalized);
  if (!ALLOWED_PORTS.has(u.port)) return { ok: false, reason: 'port_not_allowed' };
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();

  // Literal IP target — no DNS needed.
  if (ipv4ToInt(host) !== null || host.includes(':')) {
    if (isPrivateOrReservedIp(host)) return { ok: false, reason: 'private_ip' };
    return { ok: true, url: normalized, addresses: [host] };
  }
  if (isHostnameObviouslyLocal(host)) return { ok: false, reason: 'local_hostname' };

  let records;
  try {
    records = await lookupImpl(host, { all: true, verbatim: true });
  } catch (_) {
    return { ok: false, reason: 'dns_failed' };
  }
  const list = Array.isArray(records) ? records : (records && records.address ? [records] : []);
  if (!list.length) return { ok: false, reason: 'dns_empty' };
  // Reject if ANY resolved address is private (prevents round-robin DNS rebinding).
  for (const r of list) {
    if (isPrivateOrReservedIp(r.address)) return { ok: false, reason: 'private_ip' };
  }
  return { ok: true, url: normalized, addresses: list.map((r) => r.address) };
}

async function readBodyCapped(res, maxBytes) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) return { ok: false, reason: 'too_large' };
    return { ok: true, text: buf.toString('utf8') };
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength || value.length || 0;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch (_) {}
          return { ok: false, reason: 'too_large' };
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    try { reader.releaseLock(); } catch (_) {}
  }
  return { ok: true, text: Buffer.concat(chunks).toString('utf8') };
}

/**
 * Fetches a URL with manual redirect validation and byte cap.
 * Only returns text bodies (HTML or JSON). Never sends cookies, auth headers, or client IPs.
 */
async function fetchTextSafely(rawUrl, opts = {}) {
  const {
    fetchImpl = globalThis.fetch,
    lookupImpl,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBytes = MAX_HTML_BYTES,
    maxRedirects = DEFAULT_MAX_REDIRECTS,
    accept = 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
    allowedContentTypes = null
  } = opts;
  if (!lookupImpl) throw new Error('lookupImpl is required');

  let currentUrl = rawUrl;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = await validateUrlTarget(currentUrl, lookupImpl);
    if (!check.ok) return { ok: false, reason: check.reason, blocked: true, url: currentUrl };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(check.url, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          Accept: accept,
          'User-Agent': 'NextLinkLinkPreview/1.0 (+https://nextlink.app; metadata fetcher)',
          'Accept-Encoding': 'identity'
        }
      });
      const status = res.status || 0;
      if ([301, 302, 303, 307, 308].includes(status)) {
        const loc = typeof res.headers?.get === 'function' ? res.headers.get('location') : null;
        if (!loc) return { ok: false, reason: 'redirect_without_location', url: check.url };
        try {
          currentUrl = new URL(loc, check.url).toString();
        } catch (_) {
          return { ok: false, reason: 'invalid_redirect_target', url: check.url };
        }
        continue; // re-validated at top of next hop (never auto-follow private IPs)
      }
      if (status < 200 || status >= 300) {
        return { ok: false, reason: `http_${status}`, status, url: check.url };
      }
      const contentLengthHeader = typeof res.headers?.get === 'function' ? res.headers.get('content-length') : null;
      if (contentLengthHeader && /^\d+$/.test(String(contentLengthHeader).trim())) {
        if (Number(contentLengthHeader) > maxBytes) {
          return { ok: false, reason: 'too_large', url: check.url };
        }
      }
      const contentType = ((typeof res.headers?.get === 'function' ? res.headers.get('content-type') : '') || '').toLowerCase();
      if (allowedContentTypes && contentType) {
        const okType = allowedContentTypes.some((t) => contentType.includes(t));
        if (!okType) return { ok: false, reason: 'unsupported_content_type', contentType, url: check.url };
      } else if (!contentType || (!contentType.includes('html') && !contentType.includes('xml') && !contentType.includes('text/plain'))) {
        return { ok: false, reason: 'unsupported_content_type', contentType, url: check.url };
      }
      const body = await readBodyCapped(res, maxBytes);
      if (!body.ok) return { ok: false, reason: body.reason, url: check.url };
      return { ok: true, text: body.text, finalUrl: check.url, contentType, status };
    } catch (err) {
      const aborted = err && (err.name === 'AbortError' || err.name === 'TimeoutError');
      return { ok: false, reason: aborted ? 'timeout' : 'network_error', url: check.url };
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, reason: MAX_REDIRECT_HOPS_PLATFORM, url: rawUrl };
}

function decodeHtmlEntities(str) {
  if (!str) return '';
  const named = {
    amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
    mdash: '—', ndash: '–', hellip: '…', copy: '©', reg: '®', trade: '™', middot: '·', bull: '•'
  };
  return String(str).replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (full, code) => {
    try {
      if (code[0] === '#') {
        const hex = code[1].toLowerCase() === 'x';
        const n = parseInt(code.slice(hex ? 2 : 1), hex ? 16 : 10);
        if (!Number.isFinite(n) || n < 0 || n > 0x10ffff) return '';
        return String.fromCodePoint(n);
      }
      return Object.prototype.hasOwnProperty.call(named, code.toLowerCase()) ? named[code.toLowerCase()] : '';
    } catch (_) {
      return '';
    }
  });
}

function sanitizeText(value, maxLen) {
  if (value === null || value === undefined) return null;
  const stripped = decodeHtmlEntities(String(value))
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!stripped) return null;
  return stripped.length > maxLen ? stripped.slice(0, maxLen).trim() : stripped;
}

function parseAttributes(tag) {
  const attrs = {};
  const re = /([a-zA-Z_:][a-zA-Z0-9_:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let m;
  while ((m = re.exec(tag)) !== null) {
    attrs[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : (m[3] !== undefined ? m[3] : m[4]);
  }
  return attrs;
}

function resolveHttpUrl(maybeRelative, baseUrl, maxLen = 2048) {
  if (!maybeRelative || typeof maybeRelative !== 'string') return null;
  const clean = decodeHtmlEntities(maybeRelative.trim());
  if (!clean) return null;
  try {
    const u = new URL(clean, baseUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (u.username || u.password) return null;
    u.hash = '';
    const s = u.toString();
    return s.length <= maxLen ? s : null;
  } catch (_) {
    return null;
  }
}

function isSafePublicHttpUrl(urlStr) {
  if (typeof urlStr !== 'string' || !urlStr || urlStr.length > MAX_URL_LENGTH) return false;
  try {
    const u = new URL(urlStr);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if (!ALLOWED_PORTS.has(u.port)) return false;
    const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (ipv4ToInt(host) !== null || host.includes(':')) return !isPrivateOrReservedIp(host);
    return !isHostnameObviouslyLocal(host);
  } catch (_) {
    return false;
  }
}

function safeImageUrl(value) {
  return isSafePublicHttpUrl(value) ? value : null;
}

function parseHtmlMetadata(html, finalUrl) {
  const safeHtml = typeof html === 'string' ? html.slice(0, MAX_HTML_BYTES) : '';
  // Strip scripts/styles/noscript so title/meta inside them are never matched.
  const cleaned = safeHtml
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ');

  const meta = {};
  const tagPattern = (name) => new RegExp(`<${name}\\b(?:"[^"]*"|'[^']*'|[^>"'])*>`, 'gi');
  const metaTags = cleaned.match(tagPattern('meta')) || [];
  for (const tag of metaTags) {
    const attrs = parseAttributes(tag);
    const key = (attrs.property || attrs.name || '').trim().toLowerCase();
    const val = attrs.content;
    if (key && typeof val === 'string' && val.length > 0) {
      // Prefer Open Graph over twitter duplicates; first occurrence wins per key.
      if (!(key in meta)) meta[key] = val;
    }
  }

  let faviconHref = null;
  const linkTags = cleaned.match(tagPattern('link')) || [];
  for (const tag of linkTags) {
    const attrs = parseAttributes(tag);
    const rel = (attrs.rel || '').toLowerCase();
    if (rel === 'icon' || rel === 'shortcut icon' || rel === 'apple-touch-icon') {
      if (attrs.href) { faviconHref = attrs.href; break; }
    }
  }

  const titleMatch = cleaned.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleTag = titleMatch ? titleMatch[1] : null;

  const pick = (...keys) => {
    for (const k of keys) {
      if (meta[k]) return meta[k];
    }
    return null;
  };

  const title = sanitizeText(pick('og:title', 'twitter:title') || titleTag, 200);
  const description = sanitizeText(pick('og:description', 'twitter:description', 'description'), 400);
  const imageUrl = safeImageUrl(resolveHttpUrl(pick('og:image:secure_url', 'og:image', 'twitter:image', 'twitter:image:src'), finalUrl));
  const siteName = sanitizeText(pick('og:site_name', 'application-name'), 120);
  const ogType = sanitizeText(pick('og:type'), 60);
  const origin = (() => { try { return new URL(finalUrl).origin; } catch (_) { return null; } })();
  const faviconUrl = safeImageUrl(resolveHttpUrl(faviconHref, finalUrl)) || (isSafePublicHttpUrl(origin ? `${origin}/favicon.ico` : '') ? `${origin}/favicon.ico` : null);

  return { title, description, image_url: imageUrl, favicon_url: faviconUrl, site_name: siteName, og_type: ogType };
}

function parseOEmbedPayload(data, platformInfo, finalUrl) {
  if (!data || typeof data !== 'object') return null;
  const title = sanitizeText(data.title, 200);
  const author = sanitizeText(data.author_name, 120);
  const provider = sanitizeText(data.provider_name, 120) || platformInfo.platformLabel;
  const image = safeImageUrl(resolveHttpUrl(data.thumbnail_url, finalUrl));
  // For X tweets, publish.twitter.com returns HTML blockquote text instead of title.
  let description = author ? `By ${author}` : null;
  if (!title && platformInfo.platform === 'x' && typeof data.html === 'string') {
    const pMatch = data.html.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
    if (pMatch) description = sanitizeText(pMatch[1], 400) || description;
  }
  if (!title && !image && !description) return null;
  return {
    title: title || author || provider,
    description,
    image_url: image,
    site_name: provider,
    favicon_url: null,
    og_type: image ? 'video.other' : 'article',
    hasAuthorTitle: !title && Boolean(author)
  };
}

function buildOEmbedUrl(platformInfo, pageUrl, metaOembedToken) {
  const enc = encodeURIComponent(pageUrl);
  switch (platformInfo.platform) {
    case 'youtube':
    case 'youtube_shorts':
      return `https://www.youtube.com/oembed?url=${enc}&format=json`;
    case 'tiktok':
      return `https://www.tiktok.com/oembed?url=${enc}`;
    case 'x':
      return `https://publish.twitter.com/oembed?url=${enc}`;
    case 'facebook':
    case 'facebook_reel':
    case 'facebook_video':
    case 'instagram':
    case 'instagram_reel':
      if (metaOembedToken) {
        const endpoint = platformInfo.platform.startsWith('facebook')
          ? 'https://graph.facebook.com/v19.0/oembed_video'
          : 'https://graph.facebook.com/v19.0/oembed_media';
        return `${endpoint}?url=${enc}&access_token=${encodeURIComponent(metaOembedToken)}`;
      }
      return null;
    default:
      return null;
  }
}

function mapContentType(platformInfo, ogType, hasImage) {
  const p = platformInfo.platform;
  if (['youtube', 'youtube_shorts', 'tiktok', 'facebook_reel', 'facebook_video', 'instagram_reel'].includes(p)) return 'video';
  if (['facebook', 'instagram', 'x'].includes(p)) return 'social';
  const t = (ogType || '').toLowerCase();
  if (t.startsWith('video')) return 'video';
  if (t.startsWith('article') || t.includes('news') || t.includes('product')) return 'article';
  return 'website';
}

function buildFallbackPreview(normalizedUrl, platformInfo, reason, cacheTtlMs, nowMs) {
  const isSite = platformInfo.platform === 'website';
  const domain = platformInfo.domain || (() => { try { return new URL(normalizedUrl).hostname; } catch (_) { return ''; } })();
  let favicon = null;
  try { favicon = `${new URL(normalizedUrl).origin}/favicon.ico`; } catch (_) {}
  return {
    url: normalizedUrl,
    normalized_url: normalizedUrl,
    domain,
    title: isSite ? domain : platformInfo.platformLabel,
    description: null,
    image_url: null, // NEVER fake thumbnail
    favicon_url: favicon,
    site_name: isSite ? domain : platformInfo.platformLabel,
    content_type: mapContentType(platformInfo, null, false),
    platform: platformInfo.platform,
    platform_label: platformInfo.platformLabel,
    available: false,
    source: 'fallback',
    fallback_reason: reason || 'unavailable',
    created_at: new Date(nowMs).toISOString(),
    cache_expires_at: new Date(nowMs + Math.min(cacheTtlMs, FAILURE_CACHE_TTL_MS)).toISOString()
  };
}

/**
 * Creates a cached link-preview service.
 * cacheAdapter (optional): { get(normalizedUrl) -> row|null, put(normalizedUrl, payload, expiresAtMs) -> void }
 * Both share an in-memory bounded LRU cache + inflight request coalescing.
 */
function createLinkPreviewService(options = {}) {
  const {
    fetchImpl = globalThis.fetch,
    lookupImpl,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    cacheTtlMs = DEFAULT_CACHE_TTL_MS,
    metaOembedToken = process.env.META_OEMBED_TOKEN || '',
    cacheAdapter = null,
    nowFn = () => Date.now(),
    logger = null // optional safe logger; never logs query tokens or full URLs with query strings
  } = options;
  if (!lookupImpl) throw new Error('createLinkPreviewService requires lookupImpl');

  const memoryCache = new Map(); // normalizedUrl -> { expiresAtMs, value }
  const inflight = new Map();    // normalizedUrl -> Promise

  function memGet(key, nowMs) {
    const hit = memoryCache.get(key);
    if (!hit) return null;
    if (nowMs >= hit.expiresAtMs) {
      memoryCache.delete(key);
      return null;
    }
    // Refresh insertion order (LRU)
    memoryCache.delete(key);
    memoryCache.set(key, hit);
    return hit.value;
  }

  function memPut(key, value, expiresAtMs) {
    if (memoryCache.has(key)) memoryCache.delete(key);
    memoryCache.set(key, { expiresAtMs, value });
    while (memoryCache.size > MAX_CACHE_ENTRIES) {
      const oldest = memoryCache.keys().next().value;
      memoryCache.delete(oldest);
    }
  }

  function logSafe(code, platform) {
    if (typeof logger === 'function') logger(`[link-preview] ${code} platform=${platform}`);
  }

  async function compute(normalizedUrl) {
    const nowMs = nowFn();
    const platformInfo = classifyPlatform(normalizedUrl);
    const domain = platformInfo.domain || (() => { try { return new URL(normalizedUrl).hostname; } catch (_) { return ''; } })();

    // 1) Official no-auth oEmbed where available (YouTube, TikTok, X publish endpoint; Meta only with configured token).
    const oembedUrl = buildOEmbedUrl(platformInfo, normalizedUrl, metaOembedToken);
    if (oembedUrl) {
      const oe = await fetchTextSafely(oembedUrl, {
        fetchImpl,
        lookupImpl,
        timeoutMs,
        maxBytes: MAX_OEMBED_BYTES,
        accept: 'application/json',
        allowedContentTypes: ['json', 'text/plain']
      });
      if (oe.ok) {
        try {
          const parsed = JSON.parse(oe.text);
          const meta = parseOEmbedPayload(parsed, platformInfo, normalizedUrl);
          if (meta) {
            const origin = (() => { try { return new URL(normalizedUrl).origin; } catch (_) { return null; } })();
            const expiresAtMs = nowMs + cacheTtlMs;
            const out = {
              url: normalizedUrl,
              normalized_url: normalizedUrl,
              domain,
              title: meta.title,
              description: meta.description,
              image_url: safeImageUrl(meta.image_url),
              favicon_url: safeImageUrl(meta.favicon_url) || (origin ? `${origin}/favicon.ico` : null),
              site_name: meta.site_name || platformInfo.platformLabel,
              content_type: mapContentType(platformInfo, meta.og_type, Boolean(meta.image_url)),
              platform: platformInfo.platform,
              platform_label: platformInfo.platformLabel,
              available: true,
              source: 'oembed',
              fallback_reason: null,
              created_at: new Date(nowMs).toISOString(),
              cache_expires_at: new Date(expiresAtMs).toISOString()
            };
            return out;
          }
        } catch (_) {
          logSafe('oembed_parse_failed', platformInfo.platform);
        }
      }
      logSafe(`oembed_unavailable_${oe.reason}`, platformInfo.platform);
    }

    // Meta (Facebook/Instagram) pages behind login shells return generic OG logos/login pages.
    // Only official Meta oEmbed (with configured token) is trusted; otherwise return a clean
    // fallback card with image_url = null instead of scraping a login wall.
    const isMetaPlatform = platformInfo.platform.startsWith('facebook') || platformInfo.platform.startsWith('instagram');
    if (isMetaPlatform) {
      return buildFallbackPreview(
        normalizedUrl,
        platformInfo,
        oembedUrl ? 'meta_oembed_failed' : 'meta_oembed_not_configured',
        cacheTtlMs,
        nowMs
      );
    }

    // 2) For non-oembed or failed-oembed platforms: fetch HTML metadata via SSRF-guarded fetcher.
    const htmlFetch = await fetchTextSafely(normalizedUrl, {
      fetchImpl, lookupImpl, timeoutMs, maxBytes: MAX_HTML_BYTES
    });
    if (htmlFetch.ok) {
      const meta = parseHtmlMetadata(htmlFetch.text, htmlFetch.finalUrl || normalizedUrl);
      if (meta.title || meta.description || meta.image_url) {
        const expiresAtMs = nowMs + cacheTtlMs;
        const imageUrl = safeImageUrl(meta.image_url);
        return {
          url: normalizedUrl,
          normalized_url: normalizedUrl,
          domain,
          title: meta.title || domain,
          description: meta.description,
          image_url: imageUrl,
          favicon_url: safeImageUrl(meta.favicon_url),
          site_name: meta.site_name || (platformInfo.platform !== 'website' ? platformInfo.platformLabel : domain),
          content_type: mapContentType(platformInfo, meta.og_type, Boolean(meta.image_url)),
          platform: platformInfo.platform,
          platform_label: platformInfo.platformLabel,
          available: true,
          source: 'opengraph',
          fallback_reason: null,
          created_at: new Date(nowMs).toISOString(),
          cache_expires_at: new Date(expiresAtMs).toISOString()
        };
      }
      logSafe('og_empty', platformInfo.platform);
    } else {
      logSafe(`html_fetch_failed_${htmlFetch.reason}`, platformInfo.platform);
    }

    // 3) Clean fallback card — never fabricated thumbnails or titles.
    return buildFallbackPreview(normalizedUrl, platformInfo, htmlFetch.reason || 'metadata_unavailable', cacheTtlMs, nowMs);
  }

  async function resolveUrl(rawUrl) {
    const normalizedUrl = normalizeUrl(rawUrl);
    if (!normalizedUrl) return { ok: false, error: 'invalid_url' };

    // Authoritative SSRF target check before cache/network so private/local targets
    // never hit cache, DB, or remote fetch paths.
    const target = await validateUrlTarget(normalizedUrl, lookupImpl);
    if (!target.ok) {
      return { ok: false, error: target.reason || 'invalid_target', blocked: true };
    }
    const safeUrl = target.url || normalizedUrl;

    const nowMs = nowFn();
    const memHit = memGet(safeUrl, nowMs);
    if (memHit) return { ok: true, preview: memHit, cached: true };

    // Coalesce concurrent misses before DB read/compute.
    if (inflight.has(safeUrl)) return inflight.get(safeUrl);

    const task = (async () => {
      if (cacheAdapter && typeof cacheAdapter.get === 'function') {
        try {
          const row = await cacheAdapter.get(safeUrl);
          if (row && row.cache_expires_at && nowFn() < Date.parse(row.cache_expires_at)) {
            const value = normalizeCacheRow(row, safeUrl);
            const expMs = Date.parse(row.cache_expires_at);
            memPut(safeUrl, value, expMs);
            return { ok: true, preview: value, cached: true };
          }
        } catch (_) {
          logSafe('cache_read_error', 'website');
        }
      }

      const value = await compute(safeUrl);
      const expMs = Date.parse(value.cache_expires_at);
      memPut(safeUrl, value, expMs);
      if (cacheAdapter && typeof cacheAdapter.put === 'function') {
        try { await cacheAdapter.put(safeUrl, value, expMs); } catch (_) { logSafe('cache_write_error', value.platform); }
      }
      return { ok: true, preview: value, cached: false };
    })();
    inflight.set(safeUrl, task);
    try {
      return await task;
    } finally {
      inflight.delete(safeUrl);
    }
  }

  return {
    resolveUrl,
    // Exposed for internal tests only
    _internals: { memoryCache, inflight }
  };
}

function normalizeCacheRow(row, normalizedUrl) {
  return {
    url: normalizedUrl,
    normalized_url: normalizedUrl,
    domain: row.domain || '',
    title: row.title || null,
    description: row.description || null,
    image_url: row.image_url || null,
    favicon_url: row.favicon_url || null,
    site_name: row.site_name || null,
    content_type: row.content_type || 'website',
    platform: row.platform || 'website',
    platform_label: row.platform_label || classifyPlatform(normalizedUrl).platformLabel,
    available: Boolean(row.available),
    source: row.source || 'cache',
    fallback_reason: row.fallback_reason || null,
    created_at: row.created_at || new Date().toISOString(),
    cache_expires_at: row.cache_expires_at
  };
}

module.exports = {
  MAX_URL_LENGTH,
  MAX_HTML_BYTES,
  DEFAULT_CACHE_TTL_MS,
  normalizeUrl,
  classifyPlatform,
  extractYouTubeId,
  isPrivateOrReservedIp,
  isHostnameObviouslyLocal,
  validateUrlTarget,
  fetchTextSafely,
  decodeHtmlEntities,
  sanitizeText,
  parseHtmlMetadata,
  parseOEmbedPayload,
  buildOEmbedUrl,
  createLinkPreviewService
};
