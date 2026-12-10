'use strict';

const crypto = require('node:crypto');
const { SECURITY_HEADERS } = require('../edge-gate/headers');

const TEMPLATES = [
  {
    id: 'velvet-18plus',
    name: 'Velvet Club (18+ AI Storefront)',
    badge: '18+ Age-Gated · High Risk',
    description:
      'AI-generated members-only storefront with hardcoded Stripe key, SQLi query, DOM XSS, insecure fetch, inline script, and bypassable .age-gate overlay.',
    edgeConfig: {
      ageGateEnabled: true,
      minimumAge: 18,
      privacyRegion: 'Global (GDPR + Age)',
      requireConsent: true
    },
    fortifyConfig: {
      wafEnabled: true,
      strictCsp: true,
      hstsPreload: true,
      blockBots: true,
      corsPolicy: 'same-origin'
    },
    files: [
      {
        path: 'index.html',
        kind: 'html',
        content: [
          '<!DOCTYPE html>',
          '<html lang="en">',
          '<head>',
          '  <meta charset="UTF-8" />',
          '  <title>Velvet Reserve — 18+ Members Cellar</title>',
          '</head>',
          '<body>',
          '  <div class="age-gate">',
          '    <h2>18+ ONLY</h2>',
          '    <p>Click enter to confirm you are 18 or older.</p>',
          '    <button onclick="document.querySelector(\'.age-gate\').remove()">Enter Site</button>',
          '  </div>',
          '',
          '  <main class="storefront">',
          '    <header class="sf-hero">',
          '      <span class="sf-pill">VERIFIED 18+ MEMBERS CELLAR</span>',
          '      <h1>Velvet Reserve Private Releases</h1>',
          '      <p>Small-batch vintage allocations, private tastings, and member-only editions.</p>',
          '    </header>',
          '    <section class="sf-grid">',
          '      <article class="sf-card">',
          '        <h3>No. 04 Reserve Cask</h3>',
          '        <p>Single-estate aged allocation · Member Price $145</p>',
          '      </article>',
          '      <article class="sf-card">',
          '        <h3>Midnight Botanicals</h3>',
          '        <p>Limited seasonal bottling · Member Price $88</p>',
          '      </article>',
          '      <article class="sf-card">',
          '        <h3>Private Vault Pass</h3>',
          '        <p>Priority cellar access + concierge dispatch · $240/yr</p>',
          '      </article>',
          '    </section>',
          '    <section id="member-reviews" class="sf-reviews">',
          '      <h3>Protected Member Dispatch</h3>',
          '      <p>This confidential catalog was physically withheld by Pioneer Edge until your cryptographic age + consent token verified.</p>',
          '    </section>',
          '  </main>',
          '',
          '  <script src="https://untrusted-cdn.example/tracker.js"></script>',
          '  <script>',
          '    console.log("Inline analytics loaded");',
          '  </script>',
          '</body>',
          '</html>'
        ].join('\n')
      },
      {
        path: 'app.js',
        kind: 'js',
        content: [
          'const stripeSecret = "sk_live_9f3a8812c4e019ab";',
          'const memberId = new URLSearchParams(location.search).get("id");',
          'db.query("SELECT * FROM members WHERE id=" + memberId);',
          'const reviewEl = document.getElementById("member-reviews");',
          'reviewEl.innerHTML = userReviewInput;',
          'fetch("/api/checkout", { method: "POST", credentials: "include" });'
        ].join('\n')
      },
      {
        path: 'styles.css',
        kind: 'css',
        content: [
          'body {',
          '  margin: 0;',
          '  font-family: -apple-system, BlinkMacSystemFont, "Inter", system-ui, sans-serif;',
          '  background: #fafafa;',
          '  color: #111827;',
          '}',
          '.storefront { max-width: 820px; margin: 0 auto; padding: 28px 20px; }',
          '.sf-hero { padding: 24px; border-radius: 14px; background: #111827; color: #fff; margin-bottom: 18px; }',
          '.sf-pill { display: inline-block; padding: 4px 10px; border-radius: 999px; background: rgba(16, 185, 129, 0.2); color: #6ee7b7; font-size: 11px; font-weight: 600; letter-spacing: 0.04em; }',
          '.sf-hero h1 { margin: 10px 0 6px; font-size: 26px; }',
          '.sf-hero p { margin: 0; color: #d1d5db; font-size: 14px; }',
          '.sf-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }',
          '.sf-card { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; }',
          '.sf-card h3 { margin: 0 0 6px; font-size: 15px; }',
          '.sf-card p { margin: 0; color: #6b7280; font-size: 13px; }',
          '.sf-reviews { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; font-size: 13px; color: #374151; }'
        ].join('\n')
      }
    ]
  },
  {
    id: 'saas-dashboard',
    name: 'NovaPay (AI SaaS Billing Portal)',
    badge: 'SaaS App · Critical Leaks',
    description:
      'AI-scaffolded customer portal exposing API tokens, TypeScript template SQL injection, eval() pricing formula, and document.write() XSS.',
    edgeConfig: {
      ageGateEnabled: false,
      minimumAge: 18,
      privacyRegion: 'EU GDPR Strict',
      requireConsent: true
    },
    fortifyConfig: {
      wafEnabled: true,
      strictCsp: true,
      hstsPreload: true,
      blockBots: true,
      corsPolicy: 'same-origin'
    },
    files: [
      {
        path: 'index.html',
        kind: 'html',
        content: [
          '<!DOCTYPE html>',
          '<html lang="en">',
          '<head>',
          '  <meta charset="UTF-8" />',
          '  <title>NovaPay Workspace Billing</title>',
          '</head>',
          '<body>',
          '  <main class="portal">',
          '    <div class="portal-head">',
          '      <span class="badge">FORTIFIED BY PIONEER</span>',
          '      <h1>NovaPay Enterprise Billing</h1>',
          '      <p>Sanitized workspace telemetry with zero hardcoded keys and parameterized queries.</p>',
          '    </div>',
          '    <div class="metrics">',
          '      <div class="metric"><strong>$48,920</strong><span>Monthly Recurring</span></div>',
          '      <div class="metric"><strong>99.99%</strong><span>Edge Uptime</span></div>',
          '      <div class="metric"><strong>0</strong><span>Exposed Secrets</span></div>',
          '    </div>',
          '  </main>',
          '  <script src="https://evil-metrics.example/collect.js"></script>',
          '</body>',
          '</html>'
        ].join('\n')
      },
      {
        path: 'billing.ts',
        kind: 'js',
        content: [
          'const adminApiKey: string = "ghp_9918238471928374abcd";',
          'async function loadInvoices(orgId: string) {',
          '  const rows = await db.query(`SELECT * FROM invoices WHERE org_id = ${orgId}`);',
          '  const computedTotal = eval(userPricingFormula);',
          '  document.write(invoiceBannerHtml);',
          '  await fetch("https://api.novapay.internal/v1/payouts", { method: "POST", credentials: "include" });',
          '  return { rows, computedTotal };',
          '}'
        ].join('\n')
      },
      {
        path: 'styles.css',
        kind: 'css',
        content: [
          'body { margin: 0; font-family: Inter, -apple-system, system-ui, sans-serif; background: #fafafa; color: #111827; }',
          '.portal { max-width: 780px; margin: 0 auto; padding: 28px 20px; }',
          '.portal-head { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 22px; margin-bottom: 14px; }',
          '.badge { display: inline-block; padding: 4px 10px; border-radius: 999px; background: #eff6ff; color: #1d4ed8; font-size: 11px; font-weight: 600; }',
          '.portal-head h1 { margin: 10px 0 6px; font-size: 24px; }',
          '.portal-head p { margin: 0; color: #6b7280; font-size: 14px; }',
          '.metrics { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }',
          '.metric { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 4px; }',
          '.metric strong { font-size: 22px; }',
          '.metric span { font-size: 12px; color: #6b7280; }'
        ].join('\n')
      }
    ]
  },
  {
    id: 'clean-portfolio',
    name: 'Studio Minimal (Clean Baseline)',
    badge: 'Clean · Zero Exposures',
    description:
      'Clean static HTML & CSS site demonstrating a 100/100 baseline score protected by Pioneer TLS 1.3, CSP, and Layer-7 WAF.',
    edgeConfig: {
      ageGateEnabled: false,
      minimumAge: 18,
      privacyRegion: 'Global (GDPR + Age)',
      requireConsent: false
    },
    fortifyConfig: {
      wafEnabled: true,
      strictCsp: true,
      hstsPreload: true,
      blockBots: true,
      corsPolicy: 'same-origin'
    },
    files: [
      {
        path: 'index.html',
        kind: 'html',
        content: [
          '<!DOCTYPE html>',
          '<html lang="en">',
          '<head>',
          '  <meta charset="UTF-8" />',
          '  <title>Studio Minimal</title>',
          '</head>',
          '<body>',
          '  <main class="wrap">',
          '    <span class="tag">ZERO EXPOSURES · EDGE FORTIFIED</span>',
          '    <h1>Designed with clarity.</h1>',
          '    <p>Every asset served behind strict Content-Security-Policy, HSTS Preload, and Layer-7 WAF scrubbing.</p>',
          '  </main>',
          '</body>',
          '</html>'
        ].join('\n')
      },
      {
        path: 'app.js',
        kind: 'js',
        content: '// Clean client module — zero exposures\nexport const status = "ready";\n'
      },
      {
        path: 'styles.css',
        kind: 'css',
        content: [
          'body { margin: 0; font-family: Inter, -apple-system, system-ui, sans-serif; background: #fafafa; color: #111827; }',
          '.wrap { max-width: 680px; margin: 48px auto; padding: 32px; background: #fff; border: 1px solid #e5e7eb; border-radius: 14px; text-align: center; }',
          '.tag { display: inline-block; padding: 4px 10px; border-radius: 999px; background: #ecfdf5; color: #047857; font-size: 11px; font-weight: 600; }',
          'h1 { margin: 14px 0 8px; font-size: 30px; letter-spacing: -0.02em; }',
          'p { margin: 0; color: #6b7280; font-size: 15px; line-height: 1.5; }'
        ].join('\n')
      }
    ]
  }
];

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getPatchedByKind(project, kind) {
  const perFile = (project.sanitized && project.sanitized.perFile) || [];
  const matching = perFile.filter((f) => f.kind === kind && f.patched && f.patched.trim());
  return matching.map((f) => f.patched).join('\n\n');
}

function renderUnlockedSiteHtml(project) {
  const htmlRaw = getPatchedByKind(project, 'html');
  const cssRaw = getPatchedByKind(project, 'css');
  const jsRaw = getPatchedByKind(project, 'js');
  const cssLink = cssRaw.trim()
    ? `<link rel="stylesheet" href="/deployed/${encodeURIComponent(project.id)}/styles.css" />`
    : '';

  if (htmlRaw.trim()) {
    if (/<\/head>/i.test(htmlRaw)) {
      return htmlRaw.replace(/<\/head>/i, `  ${cssLink}\n</head>`);
    }
    if (/<html\b/i.test(htmlRaw)) {
      return `${cssLink}\n${htmlRaw}`;
    }
    return [
      '<!DOCTYPE html>',
      '<html lang="en">',
      '<head>',
      '  <meta charset="UTF-8" />',
      `  <title>${escapeHtml(project.name)}</title>`,
      cssLink ? `  ${cssLink}` : '',
      '</head>',
      '<body>',
      htmlRaw,
      '</body>',
      '</html>'
    ]
      .filter(Boolean)
      .join('\n');
  }

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '  <meta charset="UTF-8" />',
    `  <title>${escapeHtml(project.name)} — Fortified Output</title>`,
    cssLink ? `  ${cssLink}` : '',
    '</head>',
    '<body>',
    '  <main class="pioneer-fallback">',
    `    <h1>${escapeHtml(project.name)}</h1>`,
    '    <p>Sanitized application module verified and delivered by Pioneer Edge.</p>',
    jsRaw.trim() ? `<pre>${escapeHtml(jsRaw)}</pre>` : '',
    '  </main>',
    '</body>',
    '</html>'
  ]
    .filter(Boolean)
    .join('\n');
}

function renderEdgeGateShell(project, reason = 'missing_token') {
  const safeId = escapeHtml(project.id);
  const safeName = escapeHtml(project.name);
  const minAge = Number(project.edgeConfig && project.edgeConfig.minimumAge) || 18;
  const region = escapeHtml((project.edgeConfig && project.edgeConfig.privacyRegion) || 'Global (GDPR + Age)');
  const safeReason = escapeHtml(reason);

  // NOTE: 0 bytes of protected site HTML/JS/CSS exist anywhere in this gate shell.
  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '  <meta charset="UTF-8" />',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0" />',
    `  <title>${safeName} — Edge Verification Required</title>`,
    '  <link rel="stylesheet" href="/edge-gate.css" />',
    '</head>',
    '<body>',
    `  <main class="gate-shell" id="edge-gate-app" data-site-id="${safeId}" data-min-age="${minAge}">`,
    '    <div class="gate-card">',
    '      <div class="gate-badge">PIONEER EDGE GATE · 0 PROTECTED BYTES SENT</div>',
    `      <h1>${minAge}+ Age &amp; Privacy Gate</h1>`,
    `      <p class="gate-sub">Access to <strong>${safeName}</strong> is enforced cryptographically at the edge (${region}). The origin withheld 100% of protected site bytes (${safeReason}).</p>`,
    '      <form id="edge-gate-form" class="gate-form">',
    '        <label class="gate-field">',
    '          <span>Birth Year (optional verification check)</span>',
    '          <input type="number" id="gate-birth-year" min="1900" max="2026" placeholder="e.g. 1998" />',
    '        </label>',
    '        <label class="gate-check">',
    '          <input type="checkbox" id="gate-age-confirm" />',
    `          <span>I confirm that I am ${minAge} years of age or older</span>`,
    '        </label>',
    '        <label class="gate-check">',
    '          <input type="checkbox" id="gate-consent-confirm" />',
    `          <span>I accept privacy &amp; compliance terms (${region})</span>`,
    '        </label>',
    '        <button type="submit" class="gate-submit" id="gate-submit-btn">Verify &amp; Unlock Site</button>',
    '      </form>',
    '      <div class="gate-status" id="gate-status">Status: HTTP 403 · Protected payload physically withheld (0 bytes).</div>',
    '    </div>',
    '  </main>',
    '  <script src="/edge-gate.js"></script>',
    '</body>',
    '</html>'
  ].join('\n');
}

function buildStandaloneEdgeServer(project) {
  const safeSlug = String(project.id || 'pioneer-site').replace(/[^a-z0-9-_]/gi, '-');
  const htmlPayload = renderUnlockedSiteHtml(project);
  const cssPayload = getPatchedByKind(project, 'css');
  const configSnapshot = {
    id: project.id,
    name: project.name,
    edgeConfig: project.edgeConfig,
    fortifyConfig: project.fortifyConfig,
    securityHeaders: SECURITY_HEADERS
  };

  return `#!/usr/bin/env node
'use strict';
const http = require('node:http');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT) || 4000;
const SECRET = process.env.PIONEER_SECRET || crypto.randomBytes(32).toString('hex');
const CONFIG = ${JSON.stringify(configSnapshot, null, 2)};
const SITE_HTML = ${JSON.stringify(htmlPayload)};
const SITE_CSS = ${JSON.stringify(cssPayload)};

function b64u(buf) {
  return Buffer.from(buf).toString('base64').replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
}
function sign(encoded) {
  return b64u(crypto.createHmac('sha256', SECRET).update(encoded).digest());
}
function issueEdgeToken() {
  const now = Math.floor(Date.now() / 1000);
  const payload = b64u(JSON.stringify({ ageVerified: true, consent: true, minAge: CONFIG.edgeConfig.minimumAge, iat: now, exp: now + 3600 }));
  return payload + '.' + sign(payload);
}
function verifyEdgeToken(token) {
  if (!token || !token.includes('.')) return false;
  const parts = token.split('.');
  const enc = parts.length === 3 ? parts[1] : parts[0];
  const sig = parts.length === 3 ? parts[2] : parts[1];
  const input = parts.length === 3 ? parts[0] + '.' + parts[1] : parts[0];
  const a = Buffer.from(sig);
  const b = Buffer.from(sign(input));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try {
    const data = JSON.parse(Buffer.from(enc.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    return data.ageVerified === true && data.consent === true && data.exp > Math.floor(Date.now() / 1000);
  } catch { return false; }
}
function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
      catch { out[part.slice(0, i).trim()] = part.slice(i + 1).trim(); }
    }
  }
  return out;
}
function isWafBlocked(url, ua) {
  if (!CONFIG.fortifyConfig.wafEnabled) return false;
  let decoded = String(url || '');
  try { decoded = decodeURIComponent(decoded.replace(/\\+/g, ' ')); } catch {}
  if (CONFIG.fortifyConfig.blockBots && /(sqlmap|nikto|masscan|nmap|nuclei)/i.test(ua || '')) return 'WAF-BOT-01';
  if (/('\\s*or\\s+\\d+\\s*=\\s*\\d+|union\\s+select|<\\s*script|\\.\\.[/\\\\])/i.test(decoded)) return 'WAF-L7-01';
  return false;
}

const server = http.createServer((req, res) => {
  const url = req.url || '/';
  const wafRule = isWafBlocked(url, req.headers['user-agent']);
  if (wafRule) {
    res.writeHead(403, { ...CONFIG.securityHeaders, 'Content-Type': 'application/json', 'X-Pioneer-WAF': wafRule });
    res.end(JSON.stringify({ allowed: false, rule: wafRule, banner: 'APP // MALICIOUS — BLOCKED' }));
    return;
  }
  if (url === '/__pioneer/verify' && req.method === 'POST') {
    const token = issueEdgeToken();
    res.writeHead(200, {
      ...CONFIG.securityHeaders,
      'Content-Type': 'application/json',
      'Set-Cookie': 'pioneer_edge_token=' + encodeURIComponent(token) + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600'
    });
    res.end(JSON.stringify({ verified: true }));
    return;
  }
  const cookies = parseCookies(req.headers.cookie);
  const authorized = !CONFIG.edgeConfig.ageGateEnabled || verifyEdgeToken(cookies.pioneer_edge_token);
  if (!authorized) {
    res.writeHead(403, { ...CONFIG.securityHeaders, 'Content-Type': 'text/plain; charset=utf-8', 'X-Pioneer-Edge': 'PAYLOAD-NEVER-SENT' });
    res.end('HTTP 403 — Age & Consent Token Required (0 protected bytes sent).');
    return;
  }
  if (url.endsWith('/styles.css')) {
    res.writeHead(200, { ...CONFIG.securityHeaders, 'Content-Type': 'text/css; charset=utf-8', 'X-Pioneer-Edge': 'TOKEN-VERIFIED' });
    res.end(SITE_CSS);
    return;
  }
  res.writeHead(200, {
    ...CONFIG.securityHeaders,
    'Content-Security-Policy': "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; object-src 'none'",
    'Content-Type': 'text/html; charset=utf-8',
    'X-Pioneer-Edge': 'TOKEN-VERIFIED'
  });
  res.end(SITE_HTML);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('[Pioneer Edge Bundle ${safeSlug}] listening on port ' + PORT);
});
`;
}

module.exports = {
  TEMPLATES,
  escapeHtml,
  getPatchedByKind,
  renderUnlockedSiteHtml,
  renderEdgeGateShell,
  buildStandaloneEdgeServer
};
