'use strict';

/**
 * NextLink Pro backend bridge for protected admin operations and stale-order sweeps.
 *
 * User-facing NextLink Pro operations (catalog read, create_pro_order, my orders,
 * entitlements, badge status/request) run directly against Supabase RPCs using the
 * caller's bridge JWT (auth.uid() = user UUID, RLS enforced). NO price is ever accepted
 * from the user client.
 *
 * Admin operations never run with user JWTs and never from the user Android app.
 * They go through these /pro/admin/* routes on Render, which:
 *   1. Authenticate caller via bridge JWT (requireAuthUser -> authInfo.userId = supabase UUID).
 *   2. Authorize caller if in PRO_ADMIN_USER_IDS env CSV OR is_pro_admin_for(user) in DB
 *      (pro_admins table or verification_admins table).
 *   3. Invoke security-definer Postgres RPCs granted ONLY to service_role via rpcAsService.
 *   4. Record admin actor = authenticated authInfo.userId (body-supplied actor ignored).
 *
 * Future Admin App: point its admin client at `${AUTH_BRIDGE}/pro/admin/*` with the
 * admin's Bearer bridge JWT. Never embed service_role keys or SUPABASE_JWT_SECRET in any app.
 */

const PAYMENT_NUMBER = '01867525272';
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const PENDING_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function isValidUuid(value) {
  return typeof value === 'string' && UUID_RE.test(value.trim());
}

function normalizeDecision(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'approve' || v === 'approved') return 'approve';
  if (v === 'reject' || v === 'rejected') return 'reject';
  return null;
}

function cleanText(value, maxLen) {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLen);
}

function parseLimit(value, fallback) {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.floor(n), 200);
}

function parsePriceBdt(value) {
  if (typeof value === 'boolean' || value === null || value === undefined || value === '') return null;
  const n = typeof value === 'number' ? value : Number(String(value).trim());
  if (!Number.isFinite(n) || n < 0 || n > 10_000_000) return null;
  return Math.round(n * 100) / 100;
}

function parseOrderStatusFilter(value) {
  const raw = cleanText(value, 20).toUpperCase();
  if (!raw || raw === 'ALL') return null;
  if (raw === 'PENDING' || raw === 'APPROVED' || raw === 'REJECTED' || raw === 'EXPIRED') return raw;
  return undefined; // invalid
}

function parseBadgeStatusFilter(value) {
  const raw = cleanText(value, 30).toLowerCase();
  if (!raw || raw === 'all') return null;
  if (raw === 'not_requested' || raw === 'pending' || raw === 'approved' || raw === 'rejected') return raw;
  return undefined;
}

function parseAdminEnvIds(env) {
  const raw = (env && env.PRO_ADMIN_USER_IDS) || '';
  return new Set(
    String(raw)
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
}

function createProService(options = {}) {
  const supabaseApi = options.supabaseApi || require('./supabase');
  const env = options.env || process.env;
  const logger = typeof options.logger === 'function' ? options.logger : () => {};
  const sweepIntervalMs = Number.isFinite(options.sweepIntervalMs) ? options.sweepIntervalMs : 60_000;
  let timer = null;
  let sweepInFlight = false;

  function envAdminIds() {
    return parseAdminEnvIds(env);
  }

  function isEnvAdmin(userId) {
    if (!userId) return false;
    return envAdminIds().has(String(userId).trim().toLowerCase());
  }

  async function isDbAdmin(userId) {
    if (!isValidUuid(userId)) return false;
    try {
      const r = await supabaseApi.rpcAsService('is_pro_admin_for', { p_user: userId.trim() });
      return Boolean(r && r.ok && r.data === true);
    } catch (err) {
      logger('pro admin check error', err && err.message);
      return false;
    }
  }

  async function requireProAdmin(req, res, deps) {
    const authInfo = deps.requireAuthUser(req, res);
    if (!authInfo || !authInfo.userId) return null;
    if (isEnvAdmin(authInfo.userId) || (await isDbAdmin(authInfo.userId))) {
      return authInfo;
    }
    deps.sendJson(res, 403, { ok: false, error: 'pro_admin_forbidden' });
    return null;
  }

  async function callAdminRpc(res, sendJson, fnName, params) {
    let r;
    try {
      r = await supabaseApi.rpcAsService(fnName, params);
    } catch (err) {
      sendJson(res, 502, { ok: false, error: 'upstream_rpc_error' });
      return false;
    }
    if (!r || !r.ok) {
      const status = r && r.status >= 400 && r.status < 600 ? r.status : 502;
      const upstreamMsg =
        (r && r.data && (r.data.message || r.data.error)) ||
        (r && typeof r.error === 'string' ? r.error : null) ||
        'pro_rpc_failed';
      // Never leak tokens/secrets in upstream error text.
      const safeMsg = String(upstreamMsg).slice(0, 240);
      sendJson(res, status, { ok: false, error: safeMsg });
      return false;
    }
    sendJson(res, 200, { ok: true, data: r.data === undefined ? null : r.data });
    return true;
  }

  async function readBody(req, res, readJsonBody, sendJson) {
    try {
      return await readJsonBody(req, 32 * 1024);
    } catch (_) {
      sendJson(res, 400, { ok: false, error: 'invalid_json' });
      return null;
    }
  }

  async function handleHttp(req, res, pathname, deps) {
    const { requireAuthUser, readJsonBody, sendJson } = deps;
    try {
      if (pathname === '/pro/health' && req.method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          paymentNumber: PAYMENT_NUMBER,
          paymentMethods: ['bkash', 'nagad'],
          membershipPlans: [
            { id: 'membership_lifetime', durationDays: null },
            { id: 'membership_3_months', durationDays: 90 },
            { id: 'membership_1_month', durationDays: 30 },
            { id: 'membership_15_days', durationDays: 15 },
          ],
          pendingTtlMs: PENDING_TTL_MS,
        });
        return true;
      }

      if (!pathname.startsWith('/pro/admin/')) return false;

      const admin = await requireProAdmin(req, res, { requireAuthUser, sendJson });
      if (!admin) return true;

      let query = {};
      try {
        const u = new URL(req.url || '/', 'http://localhost');
        for (const [k, v] of u.searchParams.entries()) query[k] = v;
      } catch (_) {}

      const isGet = req.method === 'GET';
      const isPost = req.method === 'POST';

      if ((pathname === '/pro/admin/orders/list') && (isGet || isPost)) {
        const body = isGet ? {} : await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const status = parseOrderStatusFilter(body.status !== undefined ? body.status : query.status);
        if (status === undefined) {
          sendJson(res, 400, { ok: false, error: 'invalid_status' });
          return true;
        }
        const search = cleanText(body.search !== undefined ? body.search : query.search, 80);
        const limit = parseLimit(body.limit !== undefined ? body.limit : query.limit, 50);
        await callAdminRpc(res, sendJson, 'admin_list_pro_orders', {
          p_status: status,
          p_limit: limit,
          p_search: search || null,
        });
        return true;
      }

      if (pathname === '/pro/admin/orders/review' && isPost) {
        const body = await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const orderId = cleanText(body.orderId || body.order_id, 64);
        const decision = normalizeDecision(body.decision);
        if (!isValidUuid(orderId)) {
          sendJson(res, 400, { ok: false, error: 'invalid_order_id' });
          return true;
        }
        if (!decision) {
          sendJson(res, 400, { ok: false, error: 'invalid_decision' });
          return true;
        }
        const note = cleanText(body.note !== undefined ? body.note : body.reviewNote, 500);
        await callAdminRpc(res, sendJson, 'admin_review_pro_order', {
          p_order_id: orderId.toLowerCase(),
          p_decision: decision,
          p_review_note: note || null,
          p_actor: admin.userId,
        });
        return true;
      }

      if (pathname === '/pro/admin/badges/list' && (isGet || isPost)) {
        const body = isGet ? {} : await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const status = parseBadgeStatusFilter(body.status !== undefined ? body.status : query.status);
        if (status === undefined) {
          sendJson(res, 400, { ok: false, error: 'invalid_badge_status' });
          return true;
        }
        const limit = parseLimit(body.limit !== undefined ? body.limit : query.limit, 50);
        await callAdminRpc(res, sendJson, 'admin_list_badge_requests', {
          p_status: status,
          p_limit: limit,
        });
        return true;
      }

      if (pathname === '/pro/admin/badges/review' && isPost) {
        const body = await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const userId = cleanText(body.userId || body.user_id, 64);
        const decision = normalizeDecision(body.decision);
        const badgeTypeRaw = cleanText(body.badgeType || body.badge_type, 16).toLowerCase();
        if (!isValidUuid(userId)) {
          sendJson(res, 400, { ok: false, error: 'invalid_user_id' });
          return true;
        }
        if (!decision) {
          sendJson(res, 400, { ok: false, error: 'invalid_decision' });
          return true;
        }
        if (badgeTypeRaw && !['gold', 'blue', 'grey'].includes(badgeTypeRaw)) {
          sendJson(res, 400, { ok: false, error: 'invalid_badge_type' });
          return true;
        }
        const note = cleanText(body.note !== undefined ? body.note : body.reviewNote, 500);
        await callAdminRpc(res, sendJson, 'admin_review_badge_request', {
          p_user_id: userId.toLowerCase(),
          p_decision: decision,
          p_review_note: note || null,
          p_badge_type: badgeTypeRaw || null,
          p_actor: admin.userId,
        });
        return true;
      }

      if (pathname === '/pro/admin/entitlements/revoke' && isPost) {
        const body = await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const userId = cleanText(body.userId || body.user_id, 64);
        const productId = cleanText(body.productId || body.product_id, 80);
        if (!isValidUuid(userId) || !productId) {
          sendJson(res, 400, { ok: false, error: 'invalid_entitlement_target' });
          return true;
        }
        const reason = cleanText(body.reason, 500);
        await callAdminRpc(res, sendJson, 'admin_revoke_pro_entitlement', {
          p_user_id: userId.toLowerCase(),
          p_product_id: productId,
          p_reason: reason || null,
          p_actor: admin.userId,
        });
        return true;
      }

      if (pathname === '/pro/admin/plans/price' && isPost) {
        const body = await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const productId = cleanText(body.productId || body.product_id, 80);
        const price = parsePriceBdt(body.priceBdt !== undefined ? body.priceBdt : body.price);
        if (!productId || price === null) {
          sendJson(res, 400, { ok: false, error: 'invalid_price' });
          return true;
        }
        await callAdminRpc(res, sendJson, 'admin_set_pro_plan_price', {
          p_product_id: productId,
          p_price_bdt: price,
          p_actor: admin.userId,
        });
        return true;
      }

      if (pathname === '/pro/admin/audit' && (isGet || isPost)) {
        const body = isGet ? {} : await readBody(req, res, readJsonBody, sendJson);
        if (body === null) return true;
        const limit = parseLimit(body.limit !== undefined ? body.limit : query.limit, 100);
        await callAdminRpc(res, sendJson, 'admin_list_pro_audit_logs', { p_limit: limit });
        return true;
      }

      if (pathname === '/pro/admin/sweep' && isPost) {
        await callAdminRpc(res, sendJson, 'sweep_expired_pro_orders', {});
        return true;
      }

      sendJson(res, 404, { ok: false, error: 'not_found' });
      return true;
    } catch (err) {
      logger('pro route error', pathname, err && err.message);
      deps.sendJson(res, 500, { ok: false, error: 'internal_error' });
      return true;
    }
  }

  async function sweepOnce() {
    if (sweepInFlight) return { ok: false, skipped: true };
    sweepInFlight = true;
    try {
      const r = await supabaseApi.rpcAsService('sweep_expired_pro_orders', {});
      if (!r || !r.ok) {
        logger('pro order sweep failed', r && r.status);
        return { ok: false, status: (r && r.status) || 0 };
      }
      const expired = r.data && typeof r.data.expired_count === 'number' ? r.data.expired_count : 0;
      if (expired > 0) logger('pro order sweep expired', expired);
      return { ok: true, expired };
    } catch (err) {
      logger('pro order sweep error', err && err.message);
      return { ok: false };
    } finally {
      sweepInFlight = false;
    }
  }

  function start() {
    if (timer) return;
    timer = setInterval(() => {
      sweepOnce().catch(() => {});
    }, sweepIntervalMs);
    if (typeof timer.unref === 'function') timer.unref();
  }

  function stop() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  return {
    handleHttp,
    sweepOnce,
    start,
    stop,
    isEnvAdmin,
    isDbAdmin,
    constants: { PAYMENT_NUMBER, PENDING_TTL_MS, sweepIntervalMs },
  };
}

module.exports = {
  createProService,
  normalizeDecision,
  parsePriceBdt,
  parseOrderStatusFilter,
  parseAdminEnvIds,
  PAYMENT_NUMBER,
  PENDING_TTL_MS,
};
