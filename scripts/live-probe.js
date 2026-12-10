'use strict';

(async () => {
  const base = process.env.PIONEER_BASE_URL || 'http://127.0.0.1:3001';
  const health = await fetch(`${base}/api/health`).then((r) => r.json());
  console.log('HEALTH:', health.ok, health.ast, `fallbackMode=${health.sandbox.fallbackMode}`, `policy=${health.sandbox.policy.mode}`);

  const runRes = await fetch(`${base}/api/projects/velvet-18plus/run`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sandboxConfig: { ramGb: 4, cpus: 4 } })
  }).then((r) => r.json());
  console.log('RUN_STARTED:', runRes.runId, JSON.stringify(runRes.sandboxConfig));

  const sseText = await fetch(`${base}/api/runs/${runRes.runId}/events`).then((r) => r.text());
  console.log('SSE_HAS_LIVE_VERDICT:', sseText.includes('VERDICT: LIVE'));

  const proj = await fetch(`${base}/api/projects/velvet-18plus`).then((r) => r.json());
  console.log('PROJECT_STATUS:', proj.project.status, 'PASSED_CHECKS:', `${proj.project.verification.passedCount}/${proj.project.verification.totalCount}`);

  const preGate = await fetch(`${base}/api/sites/velvet-18plus/payload`);
  const preText = await preGate.text();
  console.log('PRE_TOKEN_GATE:', preGate.status, 'BYTES:', preText.length);

  const verify = await fetch(`${base}/api/sites/velvet-18plus/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ageConfirmed: true, consentAccepted: true, birthYear: 1995 })
  });
  const cookie = verify.headers.get('set-cookie').split(';')[0];
  const unlocked = await fetch(`${base}/deployed/velvet-18plus`, { headers: { Cookie: cookie } });
  const unlockedHtml = await unlocked.text();
  console.log('POST_TOKEN_DEPLOYED:', unlocked.status, 'BYTES:', unlockedHtml.length);

  const waf = await fetch(`${base}/api/sites/velvet-18plus/probe`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: '/deployed/velvet-18plus', payload: "' OR 1=1--" })
  });
  const wafJson = await waf.json();
  console.log('WAF_PROBE:', waf.status, wafJson.rule, wafJson.action);
})().catch((err) => {
  console.error('LIVE_PROBE_ERROR:', err);
  process.exit(1);
});
