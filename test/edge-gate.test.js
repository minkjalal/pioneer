'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');

const { issueToken, verifyToken } = require('../services/edge-gate/token');
const { inspectWaf, createRateLimiter } = require('../services/edge-gate/waf');
const { createEdgeRouter } = require('../services/edge-gate/server');

function invokeEdge(router, { method = 'GET', url = '/', headers = {} } = {}, project = null) {
  const req = new EventEmitter();
  req.method = method;
  req.url = url;
  req.headers = { ...headers };
  req.socket = { remoteAddress: '127.0.0.1' };

  let status = 0;
  const resHeaders = {};
  const chunks = [];
  const res = {
    writeHead(code, hdrs = {}) {
      status = code;
      for (const [k, v] of Object.entries(hdrs)) resHeaders[k.toLowerCase()] = v;
    },
    end(chunk) {
      if (chunk !== undefined && chunk !== null) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
    }
  };

  if (project) {
    router.handlePayloadCheck(req, res, project);
  } else {
    router.handleDeployedRoute(req, res, url, new URL(url, 'http://edge.local').pathname);
  }

  const body = Buffer.concat(chunks).toString('utf8');
  return { status, headers: resHeaders, body };
}

test('Edge token signing validates claims, expiry, and site scoping', () => {
  const secret = 'test-edge-signing-secret-32-bytes-minimum';
  const { token } = issueToken({ ageVerified: true, consent: true, siteId: 'site-a', minimumAge: 18 }, secret);
  const ok = verifyToken(token, secret);
  assert.equal(ok.valid, true);
  assert.equal(ok.payload.siteId, 'site-a');

  const badClaims = issueToken({ ageVerified: false, consent: true, siteId: 'site-a' }, secret);
  assert.equal(verifyToken(badClaims.token, secret).valid, false);
  assert.equal(verifyToken(`${token}tampered`, secret).valid, false);
});

test('Edge Gate returns HTTP 403 and literal 0 protected bytes before token verification', () => {
  const secret = 'test-edge-signing-secret-32-bytes-minimum';
  const project = {
    id: 'velvet-18plus',
    name: 'Velvet Reserve',
    edgeConfig: { ageGateEnabled: true, minimumAge: 18, privacyRegion: 'Global', requireConsent: true },
    fortifyConfig: { wafEnabled: true, strictCsp: true, hstsPreload: true, blockBots: true, corsPolicy: 'same-origin' },
    sanitized: {
      perFile: [
        { path: 'index.html', kind: 'html', patched: '<main><h1>SECRET VIP CATALOG</h1></main>' },
        { path: 'styles.css', kind: 'css', patched: 'body { color: #111; }' }
      ]
    }
  };

  const router = createEdgeRouter({ getProject: (id) => (id === 'velvet-18plus' ? project : null), secret });

  // 1. Payload endpoint before token -> 403 & 0 bytes
  const prePayload = invokeEdge(router, { url: '/api/sites/velvet-18plus/payload' }, project);
  assert.equal(prePayload.status, 403);
  assert.equal(prePayload.body.length, 0);
  assert.equal(prePayload.headers['x-pioneer-protected-bytes'], '0');

  // 2. Deployed document before token -> 403 gate shell with zero origin bytes leaked
  const preDoc = invokeEdge(router, { url: '/deployed/velvet-18plus' });
  assert.equal(preDoc.status, 403);
  assert.equal(preDoc.headers['x-pioneer-protected-bytes'], '0');
  assert.equal(preDoc.body.includes('SECRET VIP CATALOG'), false);

  // 3. Cross-site token rejected
  const wrongSite = issueToken({ ageVerified: true, consent: true, siteId: 'other-site', minimumAge: 18 }, secret);
  const crossSite = invokeEdge(router, {
    url: '/api/sites/velvet-18plus/payload',
    headers: { cookie: `pioneer_site_token=${encodeURIComponent(wrongSite.token)}` }
  }, project);
  assert.equal(crossSite.status, 403);
  assert.equal(crossSite.body.length, 0);

  // 4. Valid site-scoped token unlocks sanitized payload
  const validTok = issueToken({ ageVerified: true, consent: true, siteId: 'velvet-18plus', minimumAge: 18 }, secret);
  const unlocked = invokeEdge(router, {
    url: '/deployed/velvet-18plus',
    headers: { cookie: `pioneer_site_token=${encodeURIComponent(validTok.token)}` }
  });
  assert.equal(unlocked.status, 200);
  assert.match(unlocked.body, /SECRET VIP CATALOG/);
});

test('Layer-7 WAF blocks attacks and sliding-window rate limiter enforces 429', () => {
  assert.equal(inspectWaf({ payload: "' OR 1=1--" }).rule, 'WAF-SQLI-01');
  assert.equal(inspectWaf({ payload: '<script>alert(1)</script>' }).rule, 'WAF-XSS-01');
  assert.equal(inspectWaf({ url: '/deployed/site?f=%2e%2e%2fetc/passwd' }).rule, 'WAF-TRAVERSAL-01');
  assert.equal(inspectWaf({ payload: '; cat /etc/shadow' }).rule, 'WAF-CMDI-01');
  assert.equal(inspectWaf({ userAgent: 'sqlmap/1.7' }).rule, 'WAF-BOT-01');
  assert.equal(inspectWaf({ payload: 'normal search' }).allowed, true);

  const limiter = createRateLimiter({ maxRequests: 2, windowMs: 10000 });
  assert.equal(limiter.check('1.2.3.4', 1000).allowed, true);
  assert.equal(limiter.check('1.2.3.4', 2000).allowed, true);
  assert.equal(limiter.check('1.2.3.4', 3000).allowed, false);
});
