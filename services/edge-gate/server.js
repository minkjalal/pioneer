'use strict';

const http = require('node:http');
const {
  SECURITY_HEADERS,
  PREVIEW_SHELL_HEADERS,
  DEPLOYED_SITE_HEADERS,
  buildSiteSecurityHeaders
} = require('./headers');
const { createDefaultSecret, issueToken, verifyToken, extractEdgeToken } = require('./token');
const { inspectWaf, createRateLimiter } = require('./waf');
const { renderUnlockedSiteHtml, renderEdgeGateShell, getPatchedByKind } = require('./renderer');

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function isSiteAuthorized(req, project, secret) {
  if (!project.edgeConfig || !project.edgeConfig.ageGateEnabled) {
    return { authorized: true, reason: 'edge_gate_disabled', payload: null };
  }
  const token = extractEdgeToken(req, 'pioneer_site_token');
  const verification = verifyToken(token, secret);
  if (!verification.valid) {
    return { authorized: false, reason: verification.reason, payload: null };
  }
  if (!verification.payload.siteId || verification.payload.siteId !== project.id) {
    return { authorized: false, reason: 'site_scope_mismatch', payload: null };
  }
  const tokenMinAge = Number(verification.payload.minimumAge) || 18;
  if (tokenMinAge < (Number(project.edgeConfig.minimumAge) || 18)) {
    return { authorized: false, reason: 'minimum_age_mismatch', payload: null };
  }
  return { authorized: true, reason: 'token_verified', payload: verification.payload };
}

function createEdgeRouter({ getProject, recordWafEvent, secret = createDefaultSecret(), rateLimiter = null } = {}) {
  const limiter =
    rateLimiter ||
    createRateLimiter({
      maxRequests: Number(process.env.EDGE_RATE_LIMIT_MAX) || 120,
      windowMs: Number(process.env.EDGE_RATE_LIMIT_WINDOW_MS) || 60000
    });

  function checkRateLimit(req, res) {
    const clientIp =
      (req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) ||
      (req.socket && req.socket.remoteAddress) ||
      'local';
    const check = limiter.check(String(clientIp).split(',')[0].trim());
    if (!check.allowed) {
      sendJson(
        res,
        429,
        { error: 'Rate limit exceeded at Edge Perimeter', retryAfterSec: check.retryAfterSec },
        { 'Retry-After': String(check.retryAfterSec), 'X-Pioneer-Edge': 'RATE-LIMITED' }
      );
      return false;
    }
    return true;
  }

  function handleDeployedRoute(req, res, rawUrl, pathname) {
    const method = (req.method || 'GET').toUpperCase();
    const deployedMatch = pathname.match(/^\/deployed\/([a-zA-Z0-9-]+)(?:\/(styles\.css|app\.js))?$/);
    if (!deployedMatch || (method !== 'GET' && method !== 'HEAD')) {
      return false;
    }
    if (!checkRateLimit(req, res)) return true;

    const siteId = deployedMatch[1];
    const asset = deployedMatch[2] || '';
    const project = getProject(siteId);
    if (!project) {
      sendJson(res, 404, { error: `Deployed site "${siteId}" not found` });
      return true;
    }

    const userAgent = (req.headers && req.headers['user-agent']) || '';
    const fortify = project.fortifyConfig || { wafEnabled: true, blockBots: true };

    if (fortify.wafEnabled) {
      const wafCheck = inspectWaf({ url: rawUrl, userAgent });
      const shouldBlock =
        wafCheck.allowed === false && (fortify.blockBots || wafCheck.rule !== 'WAF-BOT-01');
      if (shouldBlock) {
        if (recordWafEvent) {
          recordWafEvent(project.id, {
            source: 'LIVE-EDGE',
            target: rawUrl,
            vector: userAgent || rawUrl,
            rule: wafCheck.rule,
            action: wafCheck.action,
            status: 403,
            reason: wafCheck.reason
          });
        }
        sendJson(res, 403, wafCheck, { 'X-Pioneer-WAF': wafCheck.rule });
        return true;
      }
    }

    const auth = isSiteAuthorized(req, project, secret);
    if (!auth.authorized) {
      if (asset) {
        res.writeHead(403, {
          ...buildSiteSecurityHeaders(project, PREVIEW_SHELL_HEADERS),
          'Content-Length': '0',
          'Cache-Control': 'no-store',
          'X-Pioneer-Edge': 'PAYLOAD-NEVER-SENT',
          'X-Pioneer-Protected-Bytes': '0',
          'X-Pioneer-Reason': auth.reason
        });
        res.end();
        return true;
      }

      const shellHtml = renderEdgeGateShell(project, auth.reason);
      const shellBuf = Buffer.from(shellHtml, 'utf8');
      res.writeHead(403, {
        ...buildSiteSecurityHeaders(project, PREVIEW_SHELL_HEADERS),
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': String(shellBuf.length),
        'Cache-Control': 'no-store',
        'X-Pioneer-Edge': 'PAYLOAD-NEVER-SENT',
        'X-Pioneer-Protected-Bytes': '0',
        'X-Pioneer-Reason': auth.reason
      });
      res.end(method === 'HEAD' ? undefined : shellBuf);
      return true;
    }

    if (asset === 'styles.css') {
      const css = getPatchedByKind(project, 'css');
      const buf = Buffer.from(css, 'utf8');
      res.writeHead(200, {
        ...buildSiteSecurityHeaders(project, DEPLOYED_SITE_HEADERS),
        'Content-Type': 'text/css; charset=utf-8',
        'Content-Length': String(buf.length),
        'Cache-Control': 'no-store',
        'X-Pioneer-Edge': project.edgeConfig.ageGateEnabled ? 'TOKEN-VERIFIED' : 'EDGE-GATE-DISABLED'
      });
      res.end(method === 'HEAD' ? undefined : buf);
      return true;
    }

    if (asset === 'app.js') {
      const js = getPatchedByKind(project, 'js');
      const buf = Buffer.from(js, 'utf8');
      res.writeHead(200, {
        ...buildSiteSecurityHeaders(project, DEPLOYED_SITE_HEADERS),
        'Content-Type': 'application/javascript; charset=utf-8',
        'Content-Length': String(buf.length),
        'Cache-Control': 'no-store',
        'X-Pioneer-Edge': project.edgeConfig.ageGateEnabled ? 'TOKEN-VERIFIED' : 'EDGE-GATE-DISABLED'
      });
      res.end(method === 'HEAD' ? undefined : buf);
      return true;
    }

    const unlockedHtml = renderUnlockedSiteHtml(project);
    const htmlBuf = Buffer.from(unlockedHtml, 'utf8');
    res.writeHead(200, {
      ...buildSiteSecurityHeaders(project, DEPLOYED_SITE_HEADERS),
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': String(htmlBuf.length),
      'Cache-Control': 'no-store',
      'X-Pioneer-Edge': project.edgeConfig.ageGateEnabled ? 'TOKEN-VERIFIED' : 'EDGE-GATE-DISABLED',
      'X-Pioneer-Protected-Bytes': String(htmlBuf.length)
    });
    res.end(method === 'HEAD' ? undefined : htmlBuf);
    return true;
  }

  function handlePayloadCheck(req, res, project) {
    const method = (req.method || 'GET').toUpperCase();
    const auth = isSiteAuthorized(req, project, secret);
    if (!auth.authorized) {
      res.writeHead(403, {
        ...buildSiteSecurityHeaders(project, SECURITY_HEADERS),
        'Content-Length': '0',
        'Cache-Control': 'no-store',
        'X-Pioneer-Edge': 'PAYLOAD-NEVER-SENT',
        'X-Pioneer-Reason': auth.reason,
        'X-Pioneer-Protected-Bytes': '0'
      });
      res.end();
      return;
    }

    const renderedHtml = renderUnlockedSiteHtml(project);
    const payloadJson = JSON.stringify({
      status: 'DELIVERED',
      siteId: project.id,
      name: project.name,
      edgeStatus: project.edgeConfig.ageGateEnabled ? 'VERIFIED BY EDGE' : 'OPEN (EDGE GATE OFF)',
      bytesDelivered: Buffer.byteLength(renderedHtml, 'utf8'),
      html: renderedHtml,
      css: getPatchedByKind(project, 'css'),
      js: getPatchedByKind(project, 'js'),
      issuedAt: auth.payload ? new Date(auth.payload.iat * 1000).toISOString() : null,
      expiresAt: auth.payload ? new Date(auth.payload.exp * 1000).toISOString() : null
    });

    res.writeHead(200, {
      ...buildSiteSecurityHeaders(project, SECURITY_HEADERS),
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': String(Buffer.byteLength(payloadJson, 'utf8')),
      'Cache-Control': 'no-store',
      'X-Pioneer-Edge': project.edgeConfig.ageGateEnabled ? 'TOKEN-VERIFIED' : 'EDGE-GATE-DISABLED',
      'X-Pioneer-Protected-Bytes': String(Buffer.byteLength(renderedHtml, 'utf8'))
    });
    res.end(method === 'HEAD' ? undefined : payloadJson);
  }

  return {
    secret,
    issueToken,
    verifyToken,
    isSiteAuthorized,
    handleDeployedRoute,
    handlePayloadCheck
  };
}

// Standalone Edge Gate microservice entrypoint (used in Docker Compose on VPS)
if (require.main === module) {
  const CONTROL_PLANE_URL = process.env.CONTROL_PLANE_URL || 'http://control-plane:3000';
  const EDGE_PORT = Number(process.env.EDGE_PORT || process.env.PORT) || 3100;
  const HOST = process.env.HOST || '0.0.0.0';
  const { createDatabase } = require('../control-plane/db');
  const db = createDatabase(process.env.PIONEER_DATA_DIR || '/data');
  const edge = createEdgeRouter({
    getProject: (id) => db.getProject(id),
    recordWafEvent: (id, ev) => db.recordWafEvent(id, ev),
    secret: createDefaultSecret()
  });

  const server = http.createServer((req, res) => {
    const rawUrl = req.url || '/';
    const parsedUrl = new URL(rawUrl, 'http://edge.local');
    if (parsedUrl.pathname === '/health') {
      return sendJson(res, 200, { ok: true, service: 'edge-gate', waf: 'ACTIVE', tls: 'TLS 1.3' });
    }
    if (edge.handleDeployedRoute(req, res, rawUrl, parsedUrl.pathname)) {
      return;
    }
    // Proxy non-deployed edge requests (like /api/sites/:id/verify) to control-plane if running standalone
    const upstream = new URL(rawUrl, CONTROL_PLANE_URL);
    const proxyReq = http.request(
      upstream,
      { method: req.method, headers: req.headers },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );
    proxyReq.on('error', () => {
      sendJson(res, 502, { error: 'Control Plane upstream unreachable' });
    });
    req.pipe(proxyReq);
  });

  server.listen(EDGE_PORT, HOST, () => {
    console.log(`[Pioneer Edge Gate] listening on http://${HOST}:${EDGE_PORT}`);
  });
}

module.exports = {
  createEdgeRouter,
  isSiteAuthorized,
  sendJson
};
