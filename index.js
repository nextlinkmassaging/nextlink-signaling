const http = require('http');
const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');
const firebase = require('./firebase');
const auth = require('./auth');
const supabase = require('./supabase');

const PORT = process.env.PORT || 3000;
const PUSH_SECRET = process.env.PUSH_SECRET || '';

const RELAY_TYPES = new Set([
  'call-offer',
  'call-answer',
  'ice-candidate',
  'call-reject',
  'call-end',
]);

const clients = new Map();
const pendingOffers = new Map();
const pendingMessages = new Map();
const presence = new Map();

const OFFLINE_QUEUE_MS = 60_000;
const OFFLINE_QUEUE_MAX = 200;

const PRESENCE_ONLINE_MS = 75_000;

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

  const fresh = Date.now() - record.lastSeen < PRESENCE_ONLINE_MS;
  return {
    online: record.online && fresh && !record.hidden,
    lastSeen: new Date(record.lastSeen).toISOString(),
    hidden: record.hidden,
  };
}

function requirePresenceUser(req, res) {
  const payload = auth.bearer(req);
  if (!payload?.sub) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
    return null;
  }
  return payload.sub;
}

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'POST' && req.url === '/auth') {
    try {
      const body = JSON.parse((await readBody(req)) || '{}');
      const result = await auth.exchange(body.idToken);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result));
    } catch (err) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message }));
    }
    return;
  }

  if (req.method === 'GET' && req.url.startsWith('/call-offer')) {
    try {
      const url = new URL(req.url, `http://localhost:${PORT}`);
      const offerId = url.searchParams.get('id') || '';
      const pending = pendingOffers.get(offerId);

      if (!pending || pending.expiresAt < Date.now()) {
        pendingOffers.delete(offerId);
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'expired' }));
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, offerSdp: pending.offerSdp }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  if (req.method === 'GET' && req.url.startsWith('/presence')) {
    try {
      const userId = requirePresenceUser(req, res);
      if (!userId) return;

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

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, presence: result }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  if (req.method === 'POST' && req.url === '/presence/heartbeat') {
    try {
      const userId = requirePresenceUser(req, res);
      if (!userId) return;

      const body = JSON.parse((await readBody(req)) || '{}');
      touchPresence(userId, true, typeof body.hidden === 'boolean' ? body.hidden : undefined);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  if (req.method === 'POST' && req.url === '/presence/offline') {
    try {
      const userId = requirePresenceUser(req, res);
      if (!userId) return;

      const body = JSON.parse((await readBody(req)) || '{}');
      touchPresence(userId, false, typeof body.hidden === 'boolean' ? body.hidden : undefined);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  if (req.method === 'POST' && req.url === '/presence/hidden') {
    try {
      const userId = requirePresenceUser(req, res);
      if (!userId) return;

      const body = JSON.parse((await readBody(req)) || '{}');
      touchPresence(userId, true, !!body.hidden);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  if (
    req.method === 'POST' &&
    (req.url === '/call-reject' || req.url === '/call-end')
  ) {
    const type = req.url === '/call-reject' ? 'call-reject' : 'call-end';
    try {
      const payload = auth.bearer(req);
      if (!payload?.sub) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
        return;
      }

      const body = JSON.parse((await readBody(req)) || '{}');
      const to = typeof body.to === 'string' ? body.to.trim() : '';
      if (!to || to === payload.sub) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'invalid recipient' }));
        return;
      }

      const outbound = { type, from: payload.sub, to };
      const target = clients.get(to);
      let delivered = false;
      if (target && target.readyState === WebSocket.OPEN) {
        try {
          target.send(JSON.stringify(outbound));
          delivered = true;
        } catch (_) {}
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, delivered }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  if (req.method === 'POST' && req.url === '/push') {
    try {
      if (PUSH_SECRET && req.headers['x-push-secret'] !== PUSH_SECRET) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
        return;
      }

      const body = JSON.parse((await readBody(req)) || '{}');
      const result = await firebase.send(
        body.token,
        body.title || 'Next Link',
        body.body || 'New message',
        body.data || {},
        body.channel || 'nextlink_messages'
      );

      res.writeHead(result.ok ? 200 : 502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
    return;
  }

  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('nextlink signaling ok\n');
});

const wss = new WebSocketServer({ server });

function register(ws, userId, token) {
  if (!userId || typeof userId !== 'string') return;
  const payload = auth.verifyToken(token);
  if (!payload || payload.sub !== userId) {
    try { ws.send(JSON.stringify({ type: 'error', error: 'unauthorized' })); } catch (_) {}
    try { ws.close(4001, 'unauthorized'); } catch (_) {}
    log('rejected unauthorized register for', userId);
    return;
  }
  if (clients.get(userId) === ws) return;

  const previous = clients.get(userId);
  if (previous && previous !== ws) {
    try { previous.close(4000, 'replaced by new connection'); } catch (_) {}
  }

  ws.userId = userId;
  clients.set(userId, ws);

  ws.send(JSON.stringify({ type: 'registered', userId }));
  log('registered signaling user', userId);
  flushQueue(ws, userId);
}

function isOnline(userId) {
  const target = clients.get(userId);
  return !!target && target.readyState === WebSocket.OPEN;
}

function queueFor(userId, payload) {
  const now = Date.now();
  let queue = pendingMessages.get(userId);
  if (!queue) {
    queue = [];
    pendingMessages.set(userId, queue);
  }

  // Only call offers are queued, and only the newest offer per caller is kept.
  queue = queue.filter(
    (entry) =>
      entry.expiresAt > now &&
      !(
        entry.payload.type === 'call-offer' &&
        payload.type === 'call-offer' &&
        entry.payload.from === payload.from
      )
  );
  queue.push({ payload, expiresAt: now + OFFLINE_QUEUE_MS });
  if (queue.length > OFFLINE_QUEUE_MAX) queue.splice(0, queue.length - OFFLINE_QUEUE_MAX);
  pendingMessages.set(userId, queue);
  log('queued', payload.type, 'for offline', userId, 'depth', queue.length);
}

function flushQueue(ws, userId) {
  const queue = pendingMessages.get(userId);
  if (!queue || queue.length === 0) return;

  pendingMessages.delete(userId);
  const now = Date.now();
  let sent = 0;
  for (const entry of queue) {
    if (entry.expiresAt <= now) continue;
    try {
      ws.send(JSON.stringify(entry.payload));
      sent += 1;
    } catch (_) {}
  }
  log('flushed', sent, 'queued signaling message(s) to', userId);
}

async function pushCallOffer(from, to, callType, offerSdp) {
  if (!offerSdp) return;

  try {
    const [caller, callee] = await Promise.all([
      supabase.getProfile(from),
      supabase.getProfile(to),
    ]);

    if (!callee || !callee.fcm_token) {
      return;
    }

    const callerName =
      caller?.full_name || caller?.username || 'Next Link';

    const data = {
      type: 'call',
      callerId: from,
      callerName,
      callType: callType || 'audio',
    };

    if (offerSdp.length > 3200) {
      const offerId = crypto.randomBytes(18).toString('hex');
      pendingOffers.set(offerId, {
        from,
        callType: callType || 'audio',
        offerSdp,
        expiresAt: Date.now() + 60_000,
      });
      data.offerId = offerId;
    } else {
      data.offerSdp = offerSdp;
    }

    const result = await firebase.sendCallData(callee.fcm_token, data);

    if (!result.ok) {
      return;
    }
  } catch (err) {
    return;
  }
}

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.userId = null;

  try {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    const pre = url.searchParams.get('userId');
    const preToken = url.searchParams.get('token');
    if (pre && preToken) register(ws, pre, preToken);
  } catch (_) {}

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch (_) { return; }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'register') {
      register(ws, msg.userId, msg.token);
      return;
    }

    if (msg.type === 'ping') {
      try { ws.send(JSON.stringify({ type: 'pong', t: Date.now() })); } catch (_) {}
      return;
    }

    if (!ws.userId) return;
    if (msg.type === 'presence') {
      ws.send(JSON.stringify({ type: 'presence', userId: msg.userId, online: isOnline(msg.userId) }));
      return;
    }
    if (!RELAY_TYPES.has(msg.type)) return;
    if (!msg.to || typeof msg.to !== 'string' || msg.to === ws.userId) return;

    const outbound = Object.assign({}, msg, { from: ws.userId });
    const target = clients.get(msg.to);
    if (!target || target.readyState !== WebSocket.OPEN) {
      if (msg.type === 'call-offer') {
        queueFor(msg.to, outbound);
        pushCallOffer(ws.userId, msg.to, msg.callType, msg.sdp);
        try { ws.send(JSON.stringify({ type: 'peer-offline', to: msg.to })); } catch (_) {}
        log('peer offline', msg.to, 'offer queued');
      } else {
        log('peer offline', msg.to, 'dropped', msg.type);
      }
      return;
    }

    try {
      target.send(JSON.stringify(outbound));
      log('relayed', msg.type, 'from', ws.userId, 'to', msg.to);
    } catch (err) {
      log('relay failed', msg.type, 'to', msg.to, err.message);
    }
  });

  ws.on('close', () => {
    if (ws.userId && clients.get(ws.userId) === ws) {
      clients.delete(ws.userId);
    }
  });

  ws.on('error', (err) => {});
});

setInterval(() => {
  wss.clients.forEach((ws) => {
    if (ws.isAlive === false) {
      try { ws.terminate(); } catch (_) {}
      return;
    }
    ws.isAlive = false;
    try { ws.ping(); } catch (_) {}
  });
}, 25000);

setInterval(() => {
  const now = Date.now();
  for (const [id, offer] of pendingOffers) {
    if (offer.expiresAt < now) pendingOffers.delete(id);
  }
  for (const [id, queue] of pendingMessages) {
    const alive = queue.filter((entry) => entry.expiresAt > now);
    if (alive.length === 0) pendingMessages.delete(id);
    else pendingMessages.set(id, alive);
  }
  for (const [id, record] of presence) {
    if (now - record.lastSeen > 24 * 60 * 60 * 1000) presence.delete(id);
  }
}, 15000);

server.listen(PORT, () => log('nextlink signaling listening on', PORT));

process.on('SIGTERM', () => {
  log('shutting down');
  wss.clients.forEach((ws) => ws.close(1001, 'server shutting down'));
  server.close(() => process.exit(0));
});
