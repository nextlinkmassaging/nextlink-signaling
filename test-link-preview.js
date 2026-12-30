'use strict';

const assert = require('assert');
const core = require('./linkPreviewCore');
const { createLinkPreviewApi, makeLimiter } = require('./linkPreviewRoutes');

let passed = 0;
function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { passed += 1; console.log('ok -', name); })
    .catch((err) => { console.error('FAIL -', name); throw err; });
}

const PUBLIC_LOOKUP = async (host) => {
  if (host === 'private.example') return [{ address: '10.0.0.5', family: 4 }];
  if (host === 'mixed.example') return [{ address: '93.184.216.34', family: 4 }, { address: '192.168.1.2', family: 4 }];
  if (host === 'nx.example') throw new Error('ENOTFOUND');
  return [{ address: '93.184.216.34', family: 4 }];
};

function htmlResponse(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', ...headers }
  });
}

function jsonResponse(obj, status = 200) {
  return new Response(typeof obj === 'string' ? obj : JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json' }
  });
}

(async () => {
  await test('normalizeUrl strips fragments/tracking, sorts params, rejects bad inputs', () => {
    assert.strictEqual(
      core.normalizeUrl('HTTPS://WWW.Example.com:443/post/?b=2&utm_source=x&a=1#frag'),
      'https://www.example.com/post?a=1&b=2'
    );
    assert.strictEqual(core.normalizeUrl('www.example.com/news/'), 'https://www.example.com/news');
    assert.strictEqual(core.normalizeUrl('javascript:alert(1)'), null);
    assert.strictEqual(core.normalizeUrl('file:///etc/passwd'), null);
    assert.strictEqual(core.normalizeUrl('https://user:pass@example.com/'), null);
    assert.strictEqual(core.normalizeUrl('https://example.com/' + 'a'.repeat(2100)), null);
    assert.strictEqual(core.normalizeUrl(null), null);
  });

  await test('classifyPlatform maps social/video/news hosts', () => {
    assert.strictEqual(core.classifyPlatform('https://youtu.be/dQw4w9WgXcQ').platform, 'youtube');
    assert.strictEqual(core.classifyPlatform('https://youtube.com/shorts/dQw4w9WgXcQ').platform, 'youtube_shorts');
    assert.strictEqual(core.classifyPlatform('https://www.tiktok.com/@u/video/1').platform, 'tiktok');
    assert.strictEqual(core.classifyPlatform('https://x.com/u/status/1').platform, 'x');
    assert.strictEqual(core.classifyPlatform('https://www.instagram.com/reel/abc/').platform, 'instagram_reel');
    assert.strictEqual(core.classifyPlatform('https://www.instagram.com/p/abc/').platform, 'instagram');
    assert.strictEqual(core.classifyPlatform('https://www.facebook.com/reel/123').platform, 'facebook_reel');
    assert.strictEqual(core.classifyPlatform('https://fb.watch/abc/').platform, 'facebook_reel');
    assert.strictEqual(core.classifyPlatform('https://www.facebook.com/watch/?v=1').platform, 'facebook_video');
    assert.strictEqual(core.classifyPlatform('https://www.facebook.com/page/posts/1').platform, 'facebook');
    assert.strictEqual(core.classifyPlatform('https://news.example.org/story').platform, 'website');
    assert.strictEqual(core.extractYouTubeId('https://www.youtube.com/watch?v=dQw4w9WgXcQ'), 'dQw4w9WgXcQ');
    assert.strictEqual(core.extractYouTubeId('https://www.youtube.com/feed/subscriptions'), null);
  });

  await test('validateUrlTarget blocks private/reserved IPv4, IPv6, local names, ports, creds', async () => {
    const blocked = [
      'http://127.0.0.1/', 'http://10.1.2.3/', 'http://169.254.169.254/latest/meta-data/',
      'http://192.168.0.1/', 'http://172.16.5.5/', 'http://100.64.0.1/', 'http://0.0.0.0/',
      'http://[::1]/', 'http://[fc00::1]/', 'http://[fe80::1]/', 'http://[::ffff:127.0.0.1]/',
      'http://localhost/', 'http://printer.local/', 'http://intranet/', 'http://metadata.google.internal/',
      'https://example.com:8443/x', 'https://user:pass@example.com/x'
    ];
    for (const u of blocked) {
      const r = await core.validateUrlTarget(u, PUBLIC_LOOKUP);
      assert.strictEqual(r.ok, false, `expected blocked: ${u}`);
    }
    const priv = await core.validateUrlTarget('https://private.example/path', PUBLIC_LOOKUP);
    assert.strictEqual(priv.ok, false);
    assert.strictEqual(priv.reason, 'private_ip');
    const mixed = await core.validateUrlTarget('https://mixed.example/', PUBLIC_LOOKUP);
    assert.strictEqual(mixed.ok, false);
    const nx = await core.validateUrlTarget('https://nx.example/', PUBLIC_LOOKUP);
    assert.strictEqual(nx.ok, false);
    const pub = await core.validateUrlTarget('https://example.com/a', PUBLIC_LOOKUP);
    assert.strictEqual(pub.ok, true);
    const pubIp = await core.validateUrlTarget('https://93.184.216.34/a', PUBLIC_LOOKUP);
    assert.strictEqual(pubIp.ok, true);
  });

  await test('fetchTextSafely caps redirects, blocks redirect-to-private, ports, content-type, size, timeout', async () => {
    const calls = [];
    const redirectToPrivate = async (url) => {
      calls.push(url);
      return new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/admin' } });
    };
    const r1 = await core.fetchTextSafely('https://example.com/', { fetchImpl: redirectToPrivate, lookupImpl: PUBLIC_LOOKUP });
    assert.strictEqual(r1.ok, false);
    assert.strictEqual(r1.blocked, true);
    assert.strictEqual(calls.length, 1, 'must not fetch private redirect target');

    let hops = 0;
    const loop = async () => { hops += 1; return new Response(null, { status: 302, headers: { location: 'https://example.com/next' } }); };
    const r2 = await core.fetchTextSafely('https://example.com/', { fetchImpl: loop, lookupImpl: PUBLIC_LOOKUP, maxRedirects: 4 });
    assert.strictEqual(r2.ok, false);
    assert.strictEqual(r2.reason, 'Too many redirects');
    assert.strictEqual(hops, 5);

    const bigHeader = async () => htmlResponse('x', 200, { 'content-length': '999999' });
    const r3 = await core.fetchTextSafely('https://example.com/', { fetchImpl: bigHeader, lookupImpl: PUBLIC_LOOKUP, maxBytes: 1024 });
    assert.strictEqual(r3.ok, false);
    assert.strictEqual(r3.reason, 'too_large');

    const bigStream = async () => new Response(new ReadableStream({
      start(controller) {
        const chunk = new Uint8Array(700);
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.close();
      }
    }), { status: 200, headers: { 'content-type': 'text/html' } });
    const r4 = await core.fetchTextSafely('https://example.com/', { fetchImpl: bigStream, lookupImpl: PUBLIC_LOOKUP, maxBytes: 1000 });
    assert.strictEqual(r4.ok, false);
    assert.strictEqual(r4.reason, 'too_large');

    const wrongType = async () => new Response('binary', { status: 200, headers: { 'content-type': 'application/octet-stream' } });
    const r5 = await core.fetchTextSafely('https://example.com/', { fetchImpl: wrongType, lookupImpl: PUBLIC_LOOKUP });
    assert.strictEqual(r5.ok, false);
    assert.strictEqual(r5.reason, 'unsupported_content_type');

    const hanging = (url, opts) => new Promise((resolve, reject) => {
      opts.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
    });
    const r6 = await core.fetchTextSafely('https://example.com/', { fetchImpl: hanging, lookupImpl: PUBLIC_LOOKUP, timeoutMs: 25 });
    assert.strictEqual(r6.ok, false);
    assert.strictEqual(r6.reason, 'timeout');

    const notFound = async () => new Response('nope', { status: 404, headers: { 'content-type': 'text/html' } });
    const r7 = await core.fetchTextSafely('https://example.com/', { fetchImpl: notFound, lookupImpl: PUBLIC_LOOKUP });
    assert.strictEqual(r7.ok, false);
    assert.strictEqual(r7.reason, 'http_404');

    const okFetch = async () => htmlResponse('<html><head><title>Hi</title></head></html>');
    const r8 = await core.fetchTextSafely('https://example.com/', { fetchImpl: okFetch, lookupImpl: PUBLIC_LOOKUP });
    assert.strictEqual(r8.ok, true);
    assert.ok(r8.text.includes('Hi'));
  });

  await test('parseHtmlMetadata decodes entities, strips tags/scripts, rejects private/unsafe images', () => {
    const html = `<!doctype html><html><head>
      <title>Fallback &amp; Title</title>
      <script>var og = '<meta property="og:image" content="https://evil.example/fake.jpg">';</script>
      <meta property="og:title" content="Fish &amp; Chips &#x27;Special&#x27; <b>now</b>">
      <meta property="og:description" content="Line one\nLine two &middot; fresh">
      <meta property="og:image" content="/img/thumb.jpg">
      <meta property="og:site_name" content="Harbor News">
      <meta property="og:type" content="article">
      <link rel="icon" href="/favicon.ico">
    </head><body><p>hello</p></body></html>`;
    const m = core.parseHtmlMetadata(html, 'https://news.example.com/story/1');
    assert.strictEqual(m.title, "Fish & Chips 'Special' now");
    assert.strictEqual(m.description, 'Line one Line two · fresh');
    assert.strictEqual(m.image_url, 'https://news.example.com/img/thumb.jpg');
    assert.strictEqual(m.site_name, 'Harbor News');
    assert.strictEqual(m.og_type, 'article');
    assert.strictEqual(m.favicon_url, 'https://news.example.com/favicon.ico');

    const unsafe = `<meta property="og:title" content="Local"><meta property="og:image" content="http://127.0.0.1/secret.jpg"><meta property="og:image:secure_url" content="http://169.254.169.254/x">`;
    const m2 = core.parseHtmlMetadata(unsafe, 'https://news.example.com/x');
    assert.strictEqual(m2.image_url, null);

    const dataUri = `<meta property="og:title" content="Data"><meta property="og:image" content="data:image/png;base64,AAAA">`;
    assert.strictEqual(core.parseHtmlMetadata(dataUri, 'https://news.example.com/x').image_url, null);
    assert.strictEqual(core.sanitizeText('a'.repeat(500), 10).length, 10);
  });

  await test('YouTube/TikTok/X oEmbed use official metadata; missing thumbnail stays null', async () => {
    const requests = [];
    const fetchImpl = async (url) => {
      requests.push(url);
      if (url.startsWith('https://www.youtube.com/oembed')) {
        return jsonResponse({
          title: 'Demo Video', author_name: 'Creator Channel', provider_name: 'YouTube',
          thumbnail_url: 'https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg'
        });
      }
      if (url.startsWith('https://www.tiktok.com/oembed')) {
        return jsonResponse({ title: 'TikTok Clip', author_name: 'Maker', provider_name: 'TikTok', thumbnail_url: 'https://p16.tiktokcdn.com/real.jpg' });
      }
      if (url.startsWith('https://publish.twitter.com/oembed')) {
        return jsonResponse({ author_name: 'Ada', provider_name: 'Twitter', html: '<blockquote><p>Hello &amp; welcome</p></blockquote>' });
      }
      throw new Error('unexpected ' + url);
    };
    const svc = core.createLinkPreviewService({ fetchImpl, lookupImpl: PUBLIC_LOOKUP, logger: () => {} });

    const yt = await svc.resolveUrl('https://www.youtube.com/watch?v=dQw4w9WgXcQ&utm_source=x');
    assert.strictEqual(yt.ok, true);
    assert.strictEqual(yt.preview.platform, 'youtube');
    assert.strictEqual(yt.preview.content_type, 'video');
    assert.strictEqual(yt.preview.source, 'oembed');
    assert.strictEqual(yt.preview.title, 'Demo Video');
    assert.strictEqual(yt.preview.image_url, 'https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg');
    assert.strictEqual(yt.preview.available, true);

    const tt = await svc.resolveUrl('https://www.tiktok.com/@maker/video/7123456789');
    assert.strictEqual(tt.preview.source, 'oembed');
    assert.strictEqual(tt.preview.image_url, 'https://p16.tiktokcdn.com/real.jpg');

    const tw = await svc.resolveUrl('https://x.com/ada/status/123');
    assert.strictEqual(tw.preview.source, 'oembed');
    assert.strictEqual(tw.preview.content_type, 'social');
    assert.strictEqual(tw.preview.image_url, null);
    assert.strictEqual(tw.preview.title, 'Ada');
    assert.ok(tw.preview.description.includes('Hello & welcome'));
    assert.ok(requests.every((u) => u.includes('/oembed')));
  });

  await test('Facebook/Instagram never scrape login shell; use oEmbed only when Meta token set; clean fallback', async () => {
    const requests = [];
    const fetchImpl = async (url) => {
      requests.push(url);
      if (url.includes('graph.facebook.com')) {
        return jsonResponse({ title: 'Reel from Page', author_name: 'Page', provider_name: 'Facebook', thumbnail_url: 'https://scontent.xx.fbcdn.net/real-thumb.jpg' });
      }
      return htmlResponse('<html><head><meta property="og:title" content="Facebook"><meta property="og:image" content="https://static.xx.fbcdn.net/logo.png"></head></html>');
    };
    const noToken = core.createLinkPreviewService({ fetchImpl, lookupImpl: PUBLIC_LOOKUP, metaOembedToken: '', logger: () => {} });
    const fb = await noToken.resolveUrl('https://www.facebook.com/reel/1234567890/');
    assert.strictEqual(fb.ok, true);
    assert.strictEqual(fb.preview.available, false);
    assert.strictEqual(fb.preview.source, 'fallback');
    assert.strictEqual(fb.preview.image_url, null);
    assert.strictEqual(fb.preview.fallback_reason, 'meta_oembed_not_configured');
    assert.strictEqual(fb.preview.title, 'Facebook Reel');
    assert.strictEqual(requests.length, 0, 'must not fetch FB HTML/login wall');

    const ig = await noToken.resolveUrl('https://www.instagram.com/p/C123abc/');
    assert.strictEqual(ig.preview.available, false);
    assert.strictEqual(ig.preview.image_url, null);
    assert.strictEqual(ig.preview.platform, 'instagram');
    assert.strictEqual(ig.preview.source, 'fallback');

    const withToken = core.createLinkPreviewService({ fetchImpl, lookupImpl: PUBLIC_LOOKUP, metaOembedToken: 'tok', logger: () => {} });
    const reel = await withToken.resolveUrl('https://www.facebook.com/reel/1234567890/');
    assert.strictEqual(reel.preview.available, true);
    assert.strictEqual(reel.preview.source, 'oembed');
    assert.strictEqual(reel.preview.image_url, 'https://scontent.xx.fbcdn.net/real-thumb.jpg');
    assert.ok(requests[0].includes('graph.facebook.com/v19.0/oembed_video'));
    assert.ok(requests[0].includes('access_token=tok'));
  });

  await test('network errors map to network_error without leaking parser throws', async () => {
    let signal = null;
    const fetchImpl = async (url, opts) => {
      signal = opts.signal;
      throw Object.assign(new Error('this is not an abort'), { name: 'TypeError' });
    };
    const r = await core.fetchTextSafely('https://example.com/', { fetchImpl, lookupImpl: PUBLIC_LOOKUP });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.reason, 'network_error');
    assert.ok(signal && typeof signal.aborted === 'boolean');
  });

  await test('OG page success + unreachable fallback + strict hide private/cached target', async () => {
    let fetches = 0;
    let lookupCalls = 0;
    const lookup = async (host, opts) => { lookupCalls += 1; return PUBLIC_LOOKUP(host, opts); };
    const fetchImpl = async (url) => {
      fetches += 1;
      if (url.includes('unreachable.example')) return new Response('nope', { status: 503, headers: { 'content-type': 'text/html' } });
      return htmlResponse(`<html><head><title>Story</title>
        <meta property="og:title" content="Real Story">
        <meta property="og:description" content="A real description">
        <meta property="og:image" content="https://cdn.example.com/pic.jpg">
        <meta property="og:type" content="article"></head></html>`);
    };
    const svc = core.createLinkPreviewService({ fetchImpl, lookupImpl: lookup, logger: () => {} });
    const ok = await svc.resolveUrl('https://news.example.com/story');
    assert.strictEqual(ok.ok, true);
    assert.strictEqual(ok.preview.source, 'opengraph');
    assert.strictEqual(ok.preview.content_type, 'article');
    assert.strictEqual(ok.preview.title, 'Real Story');
    assert.strictEqual(ok.preview.image_url, 'https://cdn.example.com/pic.jpg');
    assert.strictEqual(fetches, 1);

    const beforeLookup = lookupCalls;
    const beforeFetch = fetches;
    const priv = await svc.resolveUrl('https://private.example/secret');
    assert.strictEqual(priv.ok, false);
    assert.strictEqual(priv.blocked, true);
    assert.strictEqual(fetches, beforeFetch, 'private target must never reach fetch');
    assert.ok(lookupCalls > beforeLookup);

    const fb = await svc.resolveUrl('http://169.254.169.254/latest/meta-data/');
    assert.strictEqual(fb.ok, false);
    assert.strictEqual(fb.blocked, true);

    const down = await svc.resolveUrl('https://unreachable.example/page');
    assert.strictEqual(down.ok, true);
    assert.strictEqual(down.preview.available, false);
    assert.strictEqual(down.preview.image_url, null);
    assert.strictEqual(down.preview.source, 'fallback');
    assert.strictEqual(down.preview.fallback_reason, 'http_503');
  });

  await test('memory cache TTL, DB cache adapter, and concurrent negative-cache sharing', async () => {
    let now = 1_000_000;
    let fetches = 0;
    let dbGets = 0;
    let dbPuts = 0;
    const db = new Map();
    const cacheAdapter = {
      async get(url) {
        dbGets += 1;
        await new Promise((r) => setTimeout(r, 10));
        return db.get(url) || null;
      },
      async put(url, value, expiresAtMs) {
        dbPuts += 1;
        db.set(url, { ...value, cache_expires_at: new Date(expiresAtMs).toISOString() });
      }
    };
    const fetchImpl = async () => {
      fetches += 1;
      await new Promise((r) => setTimeout(r, 15));
      return htmlResponse('<html><head><title>Slow</title><meta property="og:title" content="Slow Page"></head></html>');
    };
    const svc = core.createLinkPreviewService({
      fetchImpl, lookupImpl: PUBLIC_LOOKUP, cacheTtlMs: 60_000, cacheAdapter, nowFn: () => now, logger: () => {}
    });
    const [a, b] = await Promise.all([
      svc.resolveUrl('https://slow.example/page'),
      svc.resolveUrl('https://slow.example/page?utm_source=dup')
    ]);
    assert.strictEqual(fetches, 1, 'concurrent misses coalesce');
    assert.strictEqual(a.preview.title, 'Slow Page');
    assert.strictEqual(b.ok, true);
    assert.strictEqual(dbGets, 1, 'DB cache read happens once inside coalesced task');
    assert.strictEqual(dbPuts, 1);

    const c = await svc.resolveUrl('https://slow.example/page');
    assert.strictEqual(c.cached, true);
    assert.strictEqual(fetches, 1);

    now += 61_000;
    const d = await svc.resolveUrl('https://slow.example/page');
    assert.strictEqual(d.cached, false);
    assert.strictEqual(fetches, 2);

    // DB adapter row serves a cold memory cache (simulate second instance).
    now += 10_000;
    const svc2 = core.createLinkPreviewService({
      fetchImpl: async () => { throw new Error('should not fetch'); },
      lookupImpl: PUBLIC_LOOKUP, cacheTtlMs: 60_000, cacheAdapter, nowFn: () => now, logger: () => {}
    });
    const e = await svc2.resolveUrl('https://slow.example/page');
    assert.strictEqual(e.ok, true);
    assert.strictEqual(e.cached, true);
    assert.strictEqual(e.preview.title, 'Slow Page');
  });

  await test('failure preview TTL is short (2 minutes) and never fabricates thumbnail', async () => {
    let now = 5_000;
    let fetches = 0;
    const svc = core.createLinkPreviewService({
      fetchImpl: async () => { fetches += 1; return new Response('bad', { status: 500, headers: { 'content-type': 'text/html' } }); },
      lookupImpl: PUBLIC_LOOKUP, cacheTtlMs: 6 * 3600_000, nowFn: () => now, logger: () => {}
    });
    const a = await svc.resolveUrl('https://broken.example/a');
    assert.strictEqual(a.preview.image_url, null);
    const exp = Date.parse(a.preview.cache_expires_at) - now;
    assert.ok(exp <= 2 * 60_000, 'failure TTL <= 2m');
    now += 61_000;
    const b = await svc.resolveUrl('https://broken.example/a');
    assert.strictEqual(b.cached, true);
    now += 2 * 60_000;
    const c = await svc.resolveUrl('https://broken.example/a');
    assert.strictEqual(c.cached, false);
    assert.strictEqual(fetches, 2);
  });

  await test('rate limiter fixed window works', () => {
    const allow = makeLimiter({ limit: 2, windowMs: 1000 });
    assert.strictEqual(allow('u1').ok, true);
    assert.strictEqual(allow('u1').ok, true);
    assert.strictEqual(allow('u1').ok, false);
    assert.strictEqual(allow('u2').ok, true);
  });

  await test('HTTP route auth, validation, blocked status, rate limit, method guard', async () => {
    const fetchImpl = async () => htmlResponse('<html><head><meta property="og:title" content="Route Page"><meta property="og:description" content="desc"></head></html>');
    const api = createLinkPreviewApi({
      env: {},
      logger: () => {},
      fetchImpl,
      lookupImpl: PUBLIC_LOOKUP,
      cacheAdapter: null,
      metaOembedToken: '',
    });

    function makeRes() {
      return {
        statusCode: 0, body: null, headers: {},
        setHeader(k, v) { this.headers[k] = v; }
      };
    }
    async function invoke(method, authInfo, body, path = '/link-preview/resolve') {
      const res = makeRes();
      const req = { method, headers: {} };
      const deps = {
        requireAuthUser: (rq, rs) => {
          if (!authInfo) { rs.statusCode = 401; rs.body = { ok: false, error: 'unauthorized' }; return null; }
          return authInfo;
        },
        readJsonBody: async () => body,
        sendJson: (rs, status, payload) => { rs.statusCode = status; rs.body = payload; },
      };
      const handled = await api.handleHttp(req, res, path, deps);
      return { handled, res };
    }

    assert.strictEqual(await api.handleHttp({ method: 'POST' }, {}, '/other', {}), false);

    let r = await invoke('GET', { userId: 'u1' }, { url: 'https://news.example.com/a' });
    assert.strictEqual(r.res.statusCode, 405);

    r = await invoke('POST', null, { url: 'https://news.example.com/a' });
    assert.strictEqual(r.res.statusCode, 401);

    r = await invoke('POST', { userId: 'u1' }, {});
    assert.strictEqual(r.res.statusCode, 400);
    assert.strictEqual(r.res.body.error, 'invalid_body');

    r = await invoke('POST', { userId: 'u1' }, { url: 'http://127.0.0.1/x' });
    assert.strictEqual(r.res.statusCode, 422);
    assert.strictEqual(r.res.body.blocked, true);

    r = await invoke('POST', { userId: 'u1' }, { url: 'https://news.example.com/a' });
    assert.strictEqual(r.res.statusCode, 200);
    assert.strictEqual(r.res.body.ok, true);
    assert.strictEqual(r.res.body.preview.title, 'Route Page');

    // default 30/min: 3 consumed above (bad body, blocked, success), 27 remain
    let last = null;
    for (let i = 0; i < 27; i++) {
      last = await invoke('POST', { userId: 'u1' }, { url: 'https://news.example.com/a' });
    }
    assert.strictEqual(last.res.statusCode, 200);
    const over = await invoke('POST', { userId: 'u1' }, { url: 'https://news.example.com/a' });
    assert.strictEqual(over.res.statusCode, 429);
    assert.ok(over.res.headers['Retry-After']);
    const otherUser = await invoke('POST', { userId: 'u2' }, { url: 'https://news.example.com/a' });
    assert.strictEqual(otherUser.res.statusCode, 200);
  });

  console.log(`\nLink preview server tests: ${passed} passed, 0 failed`);
})().catch((err) => {
  console.error(err && err.stack || err);
  process.exit(1);
});
