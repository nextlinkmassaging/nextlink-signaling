const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');
const firebase = require('./firebase');
const auth = require('./auth');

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

function register(ws, userId) {
  if (!userId || typeof userId !== 'string') return;
  if (clients.get(userId) === ws) return;

  const previous = clients.get(userId);
  if (previous && previous !== ws) {
    try { previous.close(4000, 'replaced by new connection'); } catch (_) {}
  }

  ws.userId = userId;
  clients.set(userId, ws);

  ws.send(JSON.stringify({ type: 'registered', userId }));
  log('register', userId, '| online:', clients.size);
}

function isOnline(userId) {
  const target = clients.get(userId);
  return !!target && target.readyState === WebSocket.OPEN;
}

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.userId = null;

  const ip = req.socket.remoteAddress;
  log('connect', ip, req.url || '');

  try {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    const pre = url.searchParams.get('userId');
    if (pre) register(ws, pre);
  } catch (_) {}

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw.toString()); } catch (_) { return; }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'register') {
      register(ws, msg.userId);
      return;
    }

    if (!ws.userId) return;
    if (msg.type === 'presence') {
      ws.send(JSON.stringify({ type: 'presence', userId: msg.userId, online: isOnline(msg.userId) }));
      return;
    }
    if (!RELAY_TYPES.has(msg.type)) return;
    if (!msg.to || typeof msg.to !== 'string') return;

    const target = clients.get(msg.to);
    if (!target || target.readyState !== WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'peer-offline', to: msg.to }));
      log('offline', msg.type, ws.userId, '->', msg.to);
      return;
    }

    const outbound = Object.assign({}, msg, { from: ws.userId });
    try {
      target.send(JSON.stringify(outbound));
      log('relay', msg.type, ws.userId, '->', msg.to);
    } catch (err) {
      log('relay-error', err.message);
    }
  });

  ws.on('close', () => {
    if (ws.userId && clients.get(ws.userId) === ws) {
      clients.delete(ws.userId);
      log('disconnect', ws.userId, '| online:', clients.size);
    } else {
      log('disconnect', ip);
    }
  });

  ws.on('error', (err) => log('socket-error', ip, err.message));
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

server.listen(PORT, () => log('nextlink signaling listening on', PORT));

process.on('SIGTERM', () => {
  log('shutting down');
  wss.clients.forEach((ws) => ws.close(1001, 'server shutting down'));
  server.close(() => process.exit(0));
});
