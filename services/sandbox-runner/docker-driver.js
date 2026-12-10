'use strict';

const { execFile, spawn } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');

function buildDockerRunArgs({
  containerName,
  image = process.env.SANDBOX_DOCKER_IMAGE || 'pioneer-sandbox-worker:latest',
  ramGb,
  cpus,
  networkMode = 'none',
  workDir,
  hostPort = null,
  env = {},
  cmd = []
}) {
  const args = [
    'run',
    '--rm',
    '--name',
    containerName,
    `--memory=${ramGb}g`,
    `--memory-swap=${ramGb}g`,
    `--cpus=${cpus}`,
    `--network=${networkMode}`,
    '--read-only',
    '--tmpfs',
    '/tmp:rw,noexec,nosuid,size=64m',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--user',
    '10001:10001',
    '--pids-limit=64'
  ];

  if (workDir) {
    args.push('-v', `${workDir}:/sandbox/app:ro`);
  }

  if (hostPort && networkMode !== 'none') {
    args.push('-p', `127.0.0.1:${hostPort}:8080`);
  }

  for (const [k, v] of Object.entries(env)) {
    args.push('-e', `${k}=${v}`);
  }

  args.push(image, ...cmd);
  return args;
}

function checkDockerAvailable() {
  return new Promise((resolve) => {
    execFile('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 3000 }, (err, stdout) => {
      if (err) {
        resolve({ available: false, version: null, reason: err.message });
      } else {
        resolve({ available: true, version: String(stdout || '').trim(), reason: null });
      }
    });
  });
}

function inspectDockerStats(containerName) {
  return new Promise((resolve) => {
    execFile(
      'docker',
      ['stats', '--no-stream', '--format', '{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.PIDs}}', containerName],
      { timeout: 3000 },
      (err, stdout) => {
        if (err || !stdout) {
          resolve(null);
          return;
        }
        const [cpuPct, memUsage, memPct, pids] = String(stdout).trim().split('|');
        resolve({
          cpuPercent: parseFloat(String(cpuPct || '0').replace('%', '')) || 0,
          memUsageRaw: memUsage || '0B / 0B',
          memPercent: parseFloat(String(memPct || '0').replace('%', '')) || 0,
          pids: parseInt(pids || '0', 10) || 0
        });
      }
    );
  });
}

function runDockerStaticCheck({ containerName, specs, bundleDir }) {
  return new Promise((resolve) => {
    const start = Date.now();
    const args = buildDockerRunArgs({
      containerName,
      ramGb: specs.ramGb,
      cpus: specs.cpus,
      networkMode: 'none',
      workDir: bundleDir,
      cmd: ['node', '/app/container-worker.js', '--mode=static']
    });

    const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      execFile('docker', ['rm', '-f', containerName], () => {});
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
        dockerArgs: args
      });
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        exitCode: 1,
        durationMs: Date.now() - start,
        stdout,
        stderr: err.message,
        dockerArgs: args
      });
    });
  });
}

async function startDockerLiveServer({ containerName, specs, bundleDir, hostPort }) {
  const network = process.env.SANDBOX_DOCKER_NETWORK || 'pioneer-sandbox-net';
  const args = buildDockerRunArgs({
    containerName,
    ramGb: specs.ramGb,
    cpus: specs.cpus,
    networkMode: network,
    workDir: bundleDir,
    hostPort,
    env: { PORT: '8080', PIONEER_SANDBOX_ID: containerName },
    cmd: ['node', '/app/container-worker.js', '--mode=serve']
  });

  const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] });
  const logs = [];
  child.stdout.on('data', (d) => logs.push(d.toString().trim()));
  child.stderr.on('data', (d) => logs.push(d.toString().trim()));

  const stop = async () => {
    await new Promise((r) => execFile('docker', ['rm', '-f', containerName], () => r()));
    try { child.kill('SIGTERM'); } catch {}
  };

  return {
    containerId: containerName,
    driver: 'docker-cgroups',
    url: `http://127.0.0.1:${hostPort}`,
    dockerArgs: args,
    logs,
    getStats: () => inspectDockerStats(containerName),
    stop
  };
}

module.exports = {
  buildDockerRunArgs,
  checkDockerAvailable,
  inspectDockerStats,
  runDockerStaticCheck,
  startDockerLiveServer
};
