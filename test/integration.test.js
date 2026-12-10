'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const AdmZip = require('adm-zip');

const { createPlatformServer } = require('../services/control-plane/server');

async function startTestServer() {
  const platform = createPlatformServer({
    dataDir: ':memory:',
    secret: 'integration-test-secret-32-bytes-long',
    vaultKey: 'integration-test-vault-key-32-bytes'
  });
  await new Promise((resolve) => platform.server.listen(0, '127.0.0.1', resolve));
  const addr = platform.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  platform.setBaseUrl(baseUrl);
  return { platform, baseUrl };
}

test('End-to-end ZIP ingest, SSE autonomous agent run, Stage 03 verification, Patched ZIP export, and VPS scaling', async () => {
  const { platform, baseUrl } = await startTestServer();

  try {
    // 1. Build a real vulnerable multi-file .zip bundle
    const zip = new AdmZip();
    zip.addFile(
      'index.html',
      Buffer.from(
        '<!doctype html><html><body><div class="age-gate"><h1>18+</h1></div><main><h1>VIP Vault Store</h1></main><script>alert(1)</script></body></html>',
        'utf8'
      )
    );
    zip.addFile(
      'billing.ts',
      Buffer.from(
        'const stripeSecret: string = "sk_live_integration_9911";\ndb.query("SELECT * FROM users WHERE id=" + userId);\nreviewEl.innerHTML = comment;\nfetch("/api/pay", { method: "POST", credentials: "include" });',
        'utf8'
      )
    );
    zip.addFile('styles.css', Buffer.from('body { background: #fafafa; }', 'utf8'));
    const zipBuf = zip.toBuffer();

    // 2. Ingest ZIP with 3 GB RAM / 2 vCPU sandbox cap
    const ingestRes = await fetch(`${baseUrl}/api/projects/ingest?filename=vip-store.zip&ramGb=3&cpus=2`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/zip' },
      body: zipBuf
    });
    assert.equal(ingestRes.status, 202);
    const ingestJson = await ingestRes.json();
    assert.equal(ingestJson.accepted, true);
    const { runId, project } = ingestJson;

    // 3. Subscribe to live SSE agent event stream until 'done'
    const sseRes = await fetch(`${baseUrl}/api/runs/${encodeURIComponent(runId)}/events`);
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type'), /text\/event-stream/);
    const sseBody = await sseRes.text();
    assert.match(sseBody, /event: agent/);
    assert.match(sseBody, /ast\.parse_and_mutate/);
    assert.match(sseBody, /vault\.encrypt/);
    assert.match(sseBody, /sandbox\.spawn_static/);
    assert.match(sseBody, /sandbox\.spawn_live/);
    assert.match(sseBody, /VERDICT: LIVE/);
    assert.match(sseBody, /event: done/);

    // 4. Confirm project is LIVE with passed verification & encrypted vault metadata
    const projRes = await fetch(`${baseUrl}/api/projects/${encodeURIComponent(project.id)}`);
    assert.equal(projRes.status, 200);
    const { project: liveProj } = await projRes.json();
    assert.equal(liveProj.status, 'LIVE');
    assert.equal(liveProj.verification.passed, true);
    assert.ok(liveProj.verification.passedCount >= 7);
    assert.equal(liveProj.sandboxConfig.ramGb, 3);
    assert.equal(liveProj.sandboxConfig.cpus, 2);
    assert.equal(liveProj.vaultSecrets.length, 1);
    assert.equal(liveProj.vaultSecrets[0].keyName, 'STRIPE_SECRET');
    assert.equal(JSON.stringify(liveProj.vaultSecrets).includes('sk_live_integration_9911'), false);
    assert.equal(JSON.stringify(liveProj.sanitized.extractedSecrets).includes('sk_live_integration_9911'), false);
    const patchedBilling = liveProj.sanitized.perFile.find((f) => f.path === 'billing.ts').patched;
    assert.equal(patchedBilling.includes('sk_live_integration_9911'), false);

    // 5. Export Patched ZIP and verify contents
    const exportRes = await fetch(`${baseUrl}/api/projects/${encodeURIComponent(project.id)}/export?format=zip`);
    assert.equal(exportRes.status, 200);
    assert.equal(exportRes.headers.get('content-type'), 'application/zip');
    const exportedBuf = Buffer.from(await exportRes.arrayBuffer());
    const exportedZip = new AdmZip(exportedBuf);
    const entryNames = exportedZip.getEntries().map((e) => e.entryName);
    assert.ok(entryNames.includes('index.html'));
    assert.ok(entryNames.includes('billing.ts'));
    assert.ok(entryNames.includes('.env.vault.example'));
    assert.ok(entryNames.includes('pioneer-edge-server.js'));
    assert.ok(entryNames.includes('pioneer-security-report.json'));
    const exportedBilling = exportedZip.readAsText('billing.ts');
    assert.match(exportedBilling, /vault\.get\("STRIPE_SECRET"\)/);
    assert.equal(exportedBilling.includes('sk_live_integration_9911'), false);

    // 6. Test VPS scaling configuration endpoint
    const vpsRes = await fetch(`${baseUrl}/api/vps`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ connected: true, domain: 'vps.pioneer.test', maxRamGb: 16, maxCpus: 8 })
    });
    assert.equal(vpsRes.status, 200);
    const vpsJson = await vpsRes.json();
    assert.equal(vpsJson.policy.mode, 'vps-scaled');
    assert.equal(vpsJson.policy.maxRamGb, 16);
    assert.equal(vpsJson.policy.maxCpus, 8);

    // 7. Test Studio static assets & strict CSP headers
    const uiRes = await fetch(`${baseUrl}/`);
    assert.equal(uiRes.status, 200);
    const uiHtml = await uiRes.text();
    assert.match(uiHtml, /Project Pioneer/);
    assert.ok(uiRes.headers.get('content-security-policy').includes("script-src 'self'"));
    assert.ok(uiRes.headers.get('strict-transport-security').includes('max-age=63072000'));
  } finally {
    await platform.close();
  }
});
