'use strict';

async function runLiveVerificationSuite({ baseUrl, project, sandboxHandle }) {
  const checks = [];

  async function runCheck(id, label, fn) {
    const t0 = Date.now();
    try {
      const detail = await fn();
      checks.push({
        id,
        label,
        passed: true,
        durationMs: Date.now() - t0,
        detail
      });
    } catch (err) {
      checks.push({
        id,
        label,
        passed: false,
        durationMs: Date.now() - t0,
        detail: err.message
      });
    }
  }

  // 1. Security Headers Verification
  await runCheck('headers.security', 'Perimeter security headers (CSP, HSTS, X-Frame-Options, nosniff)', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    if (!res.ok) throw new Error(`/api/health returned ${res.status}`);
    const required = ['content-security-policy', 'strict-transport-security', 'x-content-type-options', 'x-frame-options'];
    const missing = required.filter((h) => !res.headers.get(h));
    if (missing.length > 0) throw new Error(`Missing headers: ${missing.join(', ')}`);
    return `Verified ${required.length} strict headers on HTTP ${res.status}`;
  });

  // 2. Sandbox Origin Smoke Test (inside isolated sandbox container/process)
  await runCheck('sandbox.origin', 'Isolated sandbox origin HTTP smoke test', async () => {
    if (!sandboxHandle || !sandboxHandle.url) {
      throw new Error('No live sandbox endpoint available');
    }
    const res = await fetch(`${sandboxHandle.url}/`);
    const body = await res.text();
    if (res.status !== 200 || body.length === 0) {
      throw new Error(`Sandbox returned HTTP ${res.status} (${body.length} bytes)`);
    }
    return `Sandbox ${sandboxHandle.containerId} served ${body.length} bytes with HTTP 200`;
  });

  // 3. Edge Gate 0-Byte Pre-Token Enforcement
  await runCheck('edge.zero_bytes', 'Edge Gate returns HTTP 403 & 0 protected bytes before token', async () => {
    if (project.edgeConfig && project.edgeConfig.ageGateEnabled) {
      const payloadRes = await fetch(`${baseUrl}/api/sites/${encodeURIComponent(project.id)}/payload`);
      const payloadText = await payloadRes.text();
      if (payloadRes.status !== 403) {
        throw new Error(`Expected 403 before token, got ${payloadRes.status}`);
      }
      if (payloadText.length !== 0) {
        throw new Error(`Leaked ${payloadText.length} bytes before verification`);
      }
      const docRes = await fetch(`${baseUrl}/deployed/${encodeURIComponent(project.id)}`);
      if (docRes.status !== 403 || docRes.headers.get('x-pioneer-protected-bytes') !== '0') {
        throw new Error(`Deployed route did not enforce 0-byte 403 gate (status=${docRes.status})`);
      }
      return 'HTTP 403 enforced; 0 protected origin bytes transmitted';
    }
    const openRes = await fetch(`${baseUrl}/deployed/${encodeURIComponent(project.id)}`);
    if (openRes.status !== 200) throw new Error(`Expected 200 when age gate disabled, got ${openRes.status}`);
    return 'Edge gate disabled by policy; open deployment returned HTTP 200';
  });

  // 4. Token Mint & Unlocked Verification (when edge gate enabled)
  if (project.edgeConfig && project.edgeConfig.ageGateEnabled) {
    await runCheck('edge.unlock', 'Signed HMAC/JWT cookie unlocks sanitized payload', async () => {
      const verifyRes = await fetch(`${baseUrl}/api/sites/${encodeURIComponent(project.id)}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ageConfirmed: true, consentAccepted: true, birthYear: 1995 })
      });
      if (verifyRes.status !== 200) throw new Error(`Token verification returned ${verifyRes.status}`);
      const setCookie = verifyRes.headers.get('set-cookie') || '';
      const cookiePair = setCookie.split(';')[0];
      if (!cookiePair.includes('pioneer_site_token=')) {
        throw new Error('Missing pioneer_site_token cookie');
      }
      const unlockedRes = await fetch(`${baseUrl}/deployed/${encodeURIComponent(project.id)}`, {
        headers: { Cookie: cookiePair }
      });
      const html = await unlockedRes.text();
      if (unlockedRes.status !== 200 || html.length === 0) {
        throw new Error(`Unlocked fetch failed (${unlockedRes.status})`);
      }
      if (/\bclass\s*=\s*["']age-gate["']/i.test(html)) {
        throw new Error('Client-side .age-gate markup still present in unlocked HTML');
      }
      return `HTTP 200 unlocked (${html.length} bytes); client .age-gate confirmed stripped`;
    });
  }

  // 5. Layer-7 WAF Probes (SQLi, XSS, Traversal, Bot UA)
  const wafProbes = [
    { id: 'waf.sqli', label: 'WAF blocks SQLi probe', payload: "' OR 1=1--", expectedRule: 'WAF-SQLI-01' },
    { id: 'waf.xss', label: 'WAF blocks XSS probe', payload: '<script>alert(1)</script>', expectedRule: 'WAF-XSS-01' },
    { id: 'waf.traversal', label: 'WAF blocks path traversal probe', payload: '../../etc/passwd', expectedRule: 'WAF-TRAVERSAL-01' },
    { id: 'waf.bot', label: 'WAF blocks scanner bot User-Agent', payload: 'ok', userAgent: 'sqlmap/1.7', expectedRule: 'WAF-BOT-01' }
  ];

  for (const p of wafProbes) {
    await runCheck(p.id, p.label, async () => {
      if (project.fortifyConfig && !project.fortifyConfig.wafEnabled) {
        return 'Skipped (WAF disabled by site policy)';
      }
      const res = await fetch(`${baseUrl}/api/sites/${encodeURIComponent(project.id)}/probe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: `/deployed/${project.id}`,
          payload: p.payload,
          userAgent: p.userAgent || 'PioneerVerifier/2.0'
        })
      });
      const json = await res.json();
      if (res.status !== 403 || json.rule !== p.expectedRule) {
        throw new Error(`Expected 403/${p.expectedRule}, got ${res.status}/${json.rule}`);
      }
      return `Blocked with HTTP 403 (${json.rule})`;
    });
  }

  const passedCount = checks.filter((c) => c.passed).length;
  return {
    passed: passedCount === checks.length,
    passedCount,
    totalCount: checks.length,
    verifiedAt: new Date().toISOString(),
    checks
  };
}

module.exports = { runLiveVerificationSuite };
