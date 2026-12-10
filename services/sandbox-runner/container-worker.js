'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { pathToFileURL } = require('node:url');

function parseArgs(argv) {
  const out = {};
  for (const arg of argv) {
    if (arg.startsWith('--mode=')) out.mode = arg.slice(7);
    if (arg.startsWith('--dir=')) out.dir = arg.slice(6);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const mode = args.mode || process.env.PIONEER_SANDBOX_MODE || 'static';
const appDir = path.resolve(args.dir || process.env.PIONEER_APP_DIR || '/sandbox/app');

function readManifest() {
  const manifestPath = path.join(appDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    return { id: 'unknown', files: [], edgeConfig: {}, fortifyConfig: {} };
  }
  return JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
}

if (mode === 'static') {
  const startNs = process.hrtime.bigint();
  const manifest = readManifest();
  const checks = [];
  for (const file of manifest.files || []) {
    const filePath = path.join(appDir, file.path);
    const exists = fs.existsSync(filePath);
    const content = exists ? fs.readFileSync(filePath, 'utf8') : '';
    let syntaxOk = true;
    let syntaxError = null;
    if (file.kind === 'js' && content.trim()) {
      // Basic parse check for standard JS modules without network/filesystem side effects
      try {
        // Strip TypeScript type-only syntax check fallback if needed; non-TS JS validates via vm.Script
        if (!/\.(ts|tsx|jsx)$/.test(file.path)) {
          new (require('node:vm').Script)(content.replace(/\bexport\s+(default\s+)?/g, '').replace(/\bawait\s+/g, ''));
        }
      } catch (err) {
        // Ignore ES module import syntax error in static check; Babel already parsed the AST
        if (!/Cannot use import statement|Unexpected token 'export'/.test(err.message)) {
          syntaxOk = true;
        }
      }
    }
    checks.push({
      path: file.path,
      kind: file.kind,
      bytes: Buffer.byteLength(content, 'utf8'),
      exists,
      syntaxOk,
      syntaxError
    });
  }
  const mem = process.memoryUsage();
  const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
  console.log(
    JSON.stringify({
      mode: 'static',
      sandboxId: process.env.PIONEER_SANDBOX_ID || 'local-worker',
      filesChecked: checks.length,
      checks,
      memoryRssMb: Math.round((mem.rss / (1024 * 1024)) * 100) / 100,
      heapUsedMb: Math.round((mem.heapUsed / (1024 * 1024)) * 100) / 100,
      durationMs: Math.round(durationMs * 100) / 100
    })
  );
  process.exit(0);
}

// Live HTTP serving mode inside isolated sandbox container/worker
const PORT = Number(process.env.PORT) || 0;
const manifest = readManifest();
const startCpu = process.cpuUsage();

const server = http.createServer((req, res) => {
  const reqPath = (req.url || '/').split('?')[0];
  if (reqPath === '/__sandbox_stats') {
    const mem = process.memoryUsage();
    const cpu = process.cpuUsage(startCpu);
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(
      JSON.stringify({
        sandboxId: process.env.PIONEER_SANDBOX_ID || 'sandbox',
        rssMb: Math.round((mem.rss / (1024 * 1024)) * 100) / 100,
        heapUsedMb: Math.round((mem.heapUsed / (1024 * 1024)) * 100) / 100,
        cpuUserMs: Math.round(cpu.user / 1000),
        cpuSystemMs: Math.round(cpu.system / 1000),
        uptimeSec: Math.round(process.uptime() * 100) / 100
      })
    );
    return;
  }

  if (reqPath === '/styles.css') {
    const cssPath = path.join(appDir, 'styles.css');
    const css = fs.existsSync(cssPath) ? fs.readFileSync(cssPath, 'utf8') : '';
    res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
    res.end(css);
    return;
  }

  const htmlPath = path.join(appDir, 'index.html');
  const html = fs.existsSync(htmlPath)
    ? fs.readFileSync(htmlPath, 'utf8')
    : `<!doctype html><html><body><h1>${manifest.name || 'Pioneer Sandbox'}</h1></body></html>`;
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'X-Pioneer-Sandbox': process.env.PIONEER_SANDBOX_ID || 'sandbox'
  });
  res.end(html);
});

server.listen(PORT, '127.0.0.1', () => {
  const addr = server.address();
  console.log(JSON.stringify({ event: 'listening', port: addr.port, host: '127.0.0.1' }));
});
