'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  sanitizeJsAst,
  sanitizeHtmlAst,
  sanitizeCssAst,
  sanitizeProjectFiles
} = require('../services/agent-orchestrator/ast-engine');
const { createSecretVault } = require('../services/control-plane/vault');

test('Babel AST engine rewrites JS/TS secrets, SQLi, DOM XSS, eval, and fetch credentials', () => {
  const tsSource = [
    'const stripeSecret: string = "sk_live_9f3a8812c4e019ab";',
    'async function loadMember(memberId: string) {',
    '  db.query("SELECT * FROM members WHERE id=" + memberId);',
    '  const rows = await db.execute(`SELECT * FROM orders WHERE user_id = ${memberId}`);',
    '  reviewEl.innerHTML = userReviewInput;',
    '  listEl.innerHTML += extraItem;',
    '  document.write(bannerHtml);',
    '  const total = eval(formulaInput);',
    '  await fetch("/api/checkout", { method: "POST", credentials: "include" });',
    '  return { rows, total };',
    '}'
  ].join('\n');

  const res = sanitizeJsAst(tsSource, 'billing.ts');

  assert.equal(res.extractedSecrets.length, 1);
  assert.equal(res.extractedSecrets[0].keyName, 'STRIPE_SECRET');
  assert.equal(res.extractedSecrets[0].value, 'sk_live_9f3a8812c4e019ab');

  assert.match(res.patched, /vault\.get\("STRIPE_SECRET"\)/);
  assert.doesNotMatch(res.patched, /sk_live_9f3a8812c4e019ab/);
  assert.match(res.patched, /db\.query\("SELECT \* FROM members WHERE id=\s*\?", \[memberId\]\)/);
  assert.match(res.patched, /db\.execute\("SELECT \* FROM orders WHERE user_id = \?", \[memberId\]\)/);
  assert.match(res.patched, /reviewEl\.textContent = sanitize\(userReviewInput\)/);
  assert.match(res.patched, /listEl\.append\(document\.createTextNode\(sanitize\(extraItem\)\)\)/);
  assert.match(res.patched, /document\.body\.append\(document\.createTextNode\(sanitize\(bannerHtml\)\)\)/);
  assert.match(res.patched, /JSON\.parse\(String\(formulaInput\)\)/);
  assert.match(res.patched, /credentials:\s*"same-origin"/);
  assert.match(res.patched, /mode:\s*"cors"/);
  assert.match(res.unifiedPatch, /^--- a\/billing\.ts/m);
  assert.ok(res.findings.length >= 8);
  assert.equal(res.score.gradeBefore, 'F');
  assert.equal(res.score.gradeAfter, 'A+');
});

test('parse5 HTML5 AST strips nested .age-gate, inline handlers, and untrusted scripts', () => {
  const html = [
    '<!DOCTYPE html><html><body>',
    '<div class="age-gate"><div><h2>18+</h2></div><button onclick="dismiss()">Enter</button></div>',
    '<main><button onclick="steal()">Go</button><p>Protected Storefront</p></main>',
    '<script src="https://evil.example/a.js"></script>',
    '<script>alert(1)</script>',
    '</body></html>'
  ].join('\n');

  const res = sanitizeHtmlAst(html, 'index.html');
  assert.doesNotMatch(res.patched, /class="age-gate"/);
  assert.doesNotMatch(res.patched, /\sonclick=/i);
  assert.doesNotMatch(res.patched, /evil\.example/);
  assert.doesNotMatch(res.patched, /alert\(1\)/);
  assert.match(res.patched, /Protected Storefront/);
  assert.ok(res.findings.some((f) => f.rule === 'AST-EDGE-GATE'));
  assert.ok(res.findings.some((f) => f.rule === 'AST-XSS-HANDLER'));
  assert.ok(res.findings.some((f) => f.rule === 'AST-CSP-EXTERNAL'));
  assert.ok(res.findings.some((f) => f.rule === 'AST-CSP-INLINE'));
});

test('PostCSS AST neutralizes legacy CSS expression() and javascript: URLs', () => {
  const css = `.box { width: expression(alert(1)); background: url("javascript:alert(2)"); color: #111; }`;
  const res = sanitizeCssAst(css, 'styles.css');
  assert.doesNotMatch(res.patched, /expression\(/i);
  assert.doesNotMatch(res.patched, /javascript:/i);
  assert.match(res.patched, /color:\s*#111/);
  assert.equal(res.findings.length, 2);
});

test('AES-256-GCM Secret Vault encrypts, decrypts, and masks extracted project secrets', () => {
  const vault = createSecretVault({ masterKey: '0123456789abcdef0123456789abcdef' });
  const meta = vault.setSecret('proj-1', 'STRIPE_SECRET', 'sk_live_9f3a8812c4e019ab', 'app.js');
  assert.equal(meta.keyName, 'STRIPE_SECRET');
  assert.equal(meta.maskedPreview, 'sk_l••••19ab');
  assert.equal(vault.getSecret('proj-1', 'STRIPE_SECRET'), 'sk_live_9f3a8812c4e019ab');

  const list = vault.listSecretMetadata('proj-1');
  assert.equal(list.length, 1);
  assert.equal(list[0].algorithm, 'AES-256-GCM');
  assert.equal(list[0].encrypted, true);
  assert.equal(JSON.stringify(list).includes('sk_live_9f3a8812c4e019ab'), false);
});

test('sanitizeProjectFiles aggregates multi-file findings and scores cleanly', () => {
  const agg = sanitizeProjectFiles([
    { path: 'index.html', kind: 'html', content: '<div class="age-gate">18+</div><p>Catalog</p>' },
    { path: 'app.js', kind: 'js', content: 'const apiKey = "ghp_1234567890abcdef";' },
    { path: 'styles.css', kind: 'css', content: 'body { color: #000; }' }
  ]);
  assert.equal(agg.perFile.length, 3);
  assert.equal(agg.extractedSecrets.length, 1);
  assert.equal(agg.findings.length, 2);
});
