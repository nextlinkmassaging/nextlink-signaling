'use strict';

const dns = require('dns').promises;
const { createLinkPreviewService } = require('./linkPreviewCore');

const MAX_URL_LENGTH = 2048;
const MAX_BODY_BYTES = 8 * 1024;
const DEFAULT_RATE_LIMIT = 30;
const DEFAULT_RATE_WINDOW_MS = 60 * 1000;

function cleanText(value, maxLen = 512) {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLen);
}

function makeLimiter({ limit = DEFAULT_RATE_LIMIT, windowMs = DEFAULT_RATE_WINDOW_MS } = {}) {
  const buckets = new Map(); // userId -> { count, resetAt }
  return function allow(userId) {
    const now = Date.now();
    const key = cleanText(userId, 128) || 'anon';
    const cur = buckets.get(key);
    if (!cur || cur.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return { ok: true, remaining: limit - 1 };
    }
    if (cur.count >= limit) {
      return { ok: false, retryAfterMs: Math.max(0, cur.resetAt - now) };
    }
    cur.count += 1;
    return { ok: true, remaining: Math.max(0, limit - cur.count) };
  };
}

function createSupabaseCacheAdapter(supabaseApi, logger) {
  if (!supabaseApi || typeof supabaseApi.restGet !== 'function') return null;
  return {
    async get(normalizedUrl) {
      const r = await supabaseApi.restGet(
        `link_preview_cache?select=normalized_url,domain,title,description,image_url,favicon_url,site_name,content_type,platform,platform_label,available,source,fallback_reason,created_at,cache_expires_at&normalized_url=eq.${encodeURIComponent(normalizedUrl)}&limit=1`,
        { useService: true }
      );
      if (!r.ok || !Array.isArray(r.data) || !r.data[0]) return null;
      return r.data[0];
    },
    async put(normalizedUrl, value, expiresAtMs) {
      if (typeof supabaseApi.rpcAsService !== 'function') return;
      const params = {
        p_normalized_url: normalizedUrl,
        p_domain: cleanText(value.domain, 255) || null,
        p_title: cleanText(value.title, 300) || null,
        p_description: cleanText(value.description, 500) || null,
        p_image_url: cleanText(value.image_url, 2048) || null,
        p_favicon_url: cleanText(value.favicon_url, 2048) || null,
        p_site_name: cleanText(value.site_name, 200) || null,
        p_content_type: cleanText(value.content_type, 32) || 'website',
        p_platform: cleanText(value.platform, 40) || 'website',
        p_platform_label: cleanText(value.platform_label, 80) || 'Website',
        p_available: Boolean(value.available),
        p_source: cleanText(value.source, 32) || 'fallback',
        p_fallback_reason: cleanText(value.fallback_reason, 120) || null,
        p_created_at: value.created_at || new Date().toISOString(),
        p_cache_expires_at: value.cache_expires_at || new Date(expiresAtMs).toISOString(),
      };
      const r = await supabaseApi.rpcAsService('upsert_link_preview_cache', params);
      if ((!r || !r.ok) && typeof logger === 'function') logger('[link-preview] cache_put_failed');
    }
  };
}

function createLinkPreviewApi(options = {}) {
  const env = options.env || process.env;
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const timeoutMs = Math.max(1500, Math.min(12000, Number(env.LINK_PREVIEW_TIMEOUT_MS) || 6500));
  const cacheTtlMs = Math.max(60_000, Math.min(7 * 24 * 60 * 60 * 1000, Number(env.LINK_PREVIEW_CACHE_TTL_MS) || 6 * 60 * 60 * 1000));
  const rateLimit = Math.max(5, Math.min(120, Number(env.LINK_PREVIEW_RATE_LIMIT) || DEFAULT_RATE_LIMIT));
  const rateWindowMs = Math.max(10_000, Math.min(10 * 60 * 1000, Number(env.LINK_PREVIEW_RATE_WINDOW_MS) || DEFAULT_RATE_WINDOW_MS));
  const allow = makeLimiter({ limit: rateLimit, windowMs: rateWindowMs });
  const service = createLinkPreviewService({
    fetchImpl: options.fetchImpl || globalThis.fetch,
    lookupImpl: options.lookupImpl || dns.lookup,
    timeoutMs: options.timeoutMs || timeoutMs,
    cacheTtlMs: options.cacheTtlMs || cacheTtlMs,
    metaOembedToken: options.metaOembedToken !== undefined
      ? cleanText(options.metaOembedToken, 4096)
      : cleanText(env.META_OEMBED_TOKEN || '', 4096),
    cacheAdapter: options.cacheAdapter !== undefined
      ? options.cacheAdapter
      : createSupabaseCacheAdapter(options.supabaseApi, logger),
    logger,
  });

  async function handleHttp(req, res, pathname, deps) {
    const { requireAuthUser, readJsonBody, sendJson } = deps || {};
    if (pathname !== '/link-preview/resolve') return false;
    if (req.method !== 'POST') {
      sendJson(res, 405, { ok: false, error: 'method_not_allowed' });
      return true;
    }

    const authInfo = requireAuthUser(req, res);
    if (!authInfo) return true;

    const limited = allow(authInfo.userId);
    if (!limited.ok) {
      res.setHeader('Retry-After', String(Math.ceil((limited.retryAfterMs || 1000) / 1000)));
      sendJson(res, 429, { ok: false, error: 'rate_limited' });
      return true;
    }

    const body = await readJsonBody(req, MAX_BODY_BYTES).catch(() => null);
    if (!body || typeof body.url !== 'string') {
      sendJson(res, 400, { ok: false, error: 'invalid_body' });
      return true;
    }
    const rawUrl = body.url.trim();
    if (!rawUrl || rawUrl.length > MAX_URL_LENGTH) {
      sendJson(res, 400, { ok: false, error: 'invalid_url' });
      return true;
    }

    const out = await service.resolveUrl(rawUrl);
    if (!out.ok) {
      const status = out.blocked ? 422 : 400;
      sendJson(res, status, { ok: false, error: out.error || 'preview_unavailable', blocked: Boolean(out.blocked) });
      return true;
    }
    sendJson(res, 200, { ok: true, preview: out.preview, cached: Boolean(out.cached) });
    return true;
  }

  return {
    handleHttp,
    resolveUrl: (url) => service.resolveUrl(url),
    _internals: { allow, service }
  };
}

module.exports = { createLinkPreviewApi, createSupabaseCacheAdapter, makeLimiter };
