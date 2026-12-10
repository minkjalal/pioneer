'use strict';

const { spawn } = require('node:child_process');
const path = require('node:path');
const http = require('node:http');

const WORKER_SCRIPT = path.join(__dirname, 'container-worker.js');

function buildLocalWorkerArgs({ mode, bundleDir, ramMb, port = 0 }) {
  const args = [
    `--max-old-space-size=${ramMb}`,
    WORKER_SCRIPT,
    `--mode=${mode}`,
    `--dir=${bundleDir}`
  ];
  return { args, port };
}

function runLocalStaticCheck({ containerName, specs, bundleDir }) {
  return new Promise((resolve) => {
    const start = Date.now();
    const { args } = buildLocalWorkerArgs({
      mode: 'static',
      bundleDir,
      ramMb: specs.ramMb
    });
    const child = spawn(process.execPath, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        PATH: process.env.PATH || '',
        PIONEER_SANDBOX_ID: containerName,
        PIONEER_SANDBOX_MODE: 'static',
        PIONEER_APP_DIR: bundleDir
      }
    });

    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
    }, specs.ttlMs);

    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code ?? 1,
        durationMs: Date.now() - start,
        stdout: stdout.trim(),
        stderr: stderr.trim(),
        driverArgs: args
      });
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        exitCode: 1,
        durationMs: Date.now() - start,
        stdout,
        stderr: err.message,
        driverArgs: args
      });
    });
  });
}

function startLocalLiveServer({ containerName, specs, bundleDir }) {
  return new Promise((resolve, reject) => {
    const { args } = buildLocalWorkerArgs({
      mode: 'serve',
      bundleDir,
      ramMb: specs.ramMb
    });
    const child = spawn(process.execPath, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        PATH: process.env.PATH || '',
        PORT: '0',
        PIONEER_SANDBOX_ID: containerName,
        PIONEER_SANDBOX_MODE: 'serve',
        PIONEER_APP_DIR: bundleDir
      }
    });

    const logs = [];
    let resolved = false;
    const ttlTimer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
    }, specs.ttlMs);

    const handleLine = (line) => {
      if (!line) return;
      logs.push(line);
      if (!resolved) {
        try {
          const parsed = JSON.parse(line);
          if (parsed && parsed.event === 'listening' && parsed.port) {
            resolved = true;
            const url = `http://127.0.0.1:${parsed.port}`;
            resolve({
              containerId: containerName,
              driver: 'local-isolated-process',
              url,
              driverArgs: args,
              logs,
              getStats: () =>
                new Promise((resStats) => {
                  const req = http.get(`${url}/__sandbox_stats`, (resp) => {
                    let body = '';
                    resp.on('data', (c) => { body += c.toString(); });
                    resp.on('end', () => {
                      try {
                        const s = JSON.parse(body);
                        const memPercent = Math.round(((s.rssMb || 0) / specs.ramMb) * 10000) / 100;
                        resStats({
                          cpuPercent: Math.min(100, Math.round(((s.cpuUserMs + s.cpuSystemMs) / Math.max(100, (s.uptimeSec || 1) * 1000)) * 10000) / 100),
                          memUsageRaw: `${s.rssMb} MiB / ${specs.ramGb} GiB`,
                          memPercent,
                          rssMb: s.rssMb,
                          heapUsedMb: s.heapUsedMb,
                          pids: 1
                        });
                      } catch {
                        resStats(null);
                      }
                    });
                  });
                  req.on('error', () => resStats(null));
                }),
              stop: async () => {
                clearTimeout(ttlTimer);
                try { child.kill('SIGTERM'); } catch {}
              }
            });
          }
        } catch {
          // ignore non-JSON stdout lines
        }
      }
    };

    child.stdout.on('data', (d) => {
      for (const line of d.toString().split(/\r?\n/)) handleLine(line.trim());
    });
    child.stderr.on('data', (d) => {
      logs.push(d.toString().trim());
    });
    child.on('exit', (code) => {
      clearTimeout(ttlTimer);
      if (!resolved) {
        reject(new Error(`Local sandbox worker exited early (${code}): ${logs.join(' | ')}`));
      }
    });
  });
}

module.exports = {
  buildLocalWorkerArgs,
  runLocalStaticCheck,
  startLocalLiveServer
};
