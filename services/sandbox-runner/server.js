'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const crypto = require('node:crypto');
const { getResourcePolicy, validateSandboxSpecs } = require('./resource-policy');
const {
  buildDockerRunArgs,
  checkDockerAvailable,
  runDockerStaticCheck,
  startDockerLiveServer
} = require('./docker-driver');
const { runLocalStaticCheck, startLocalLiveServer } = require('./local-driver');

function createSandboxRunner({ getVpsConfig = () => ({}) } = {}) {
  const activeSandboxes = new Map();
  let dockerStatusCache = null;

  async function getCapabilities(forceRefresh = false) {
    if (!dockerStatusCache || forceRefresh) {
      dockerStatusCache = await checkDockerAvailable();
    }
    const vpsConfig = getVpsConfig() || {};
    const policy = getResourcePolicy(vpsConfig);
    return {
      dockerAvailable: dockerStatusCache.available,
      dockerVersion: dockerStatusCache.version,
      fallbackMode: !dockerStatusCache.available,
      fallbackReason: dockerStatusCache.available
        ? null
        : 'Docker/WSL2 daemon not detected on host — using isolated local Node worker sandbox with memory cap.',
      policy,
      activeCount: activeSandboxes.size
    };
  }

  function stageBundle(project, renderedHtml = '') {
    const sandboxId = `pioneer-sbx-${crypto.randomBytes(4).toString('hex')}`;
    const bundleDir = fs.mkdtempSync(path.join(os.tmpdir(), `${sandboxId}-`));
    const perFile = (project.sanitized && project.sanitized.perFile) || [];
    const manifestFiles = [];

    for (const f of perFile) {
      const safeRel = String(f.path || 'index.html').replace(/\\/g, '/').replace(/^\/+/, '');
      const targetPath = path.join(bundleDir, safeRel);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, f.patched || '', 'utf8');
      manifestFiles.push({ path: safeRel, kind: f.kind });
    }

    if (renderedHtml) {
      fs.writeFileSync(path.join(bundleDir, 'index.html'), renderedHtml, 'utf8');
    }

    fs.writeFileSync(
      path.join(bundleDir, 'manifest.json'),
      JSON.stringify({
        id: project.id,
        name: project.name,
        files: manifestFiles,
        edgeConfig: project.edgeConfig,
        fortifyConfig: project.fortifyConfig
      }),
      'utf8'
    );

    return { sandboxId, bundleDir };
  }

  function cleanupBundle(bundleDir) {
    try {
      fs.rmSync(bundleDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  }

  async function runStaticPhase({ project, requestedSpecs = {} }) {
    const vpsConfig = getVpsConfig() || {};
    const specs = validateSandboxSpecs(requestedSpecs, vpsConfig);
    const caps = await getCapabilities();
    const { sandboxId, bundleDir } = stageBundle(project);

    const plannedDockerArgs = buildDockerRunArgs({
      containerName: sandboxId,
      ramGb: specs.ramGb,
      cpus: specs.cpus,
      networkMode: 'none',
      workDir: bundleDir,
      cmd: ['node', '/app/container-worker.js', '--mode=static']
    });

    try {
      const result = caps.dockerAvailable
        ? await runDockerStaticCheck({ containerName: sandboxId, specs, bundleDir })
        : await runLocalStaticCheck({ containerName: sandboxId, specs, bundleDir });

      let parsedOut = null;
      try {
        parsedOut = result.stdout ? JSON.parse(result.stdout.split(/\r?\n/).pop()) : null;
      } catch {
        parsedOut = null;
      }

      return {
        containerId: sandboxId,
        driver: caps.dockerAvailable ? 'docker-cgroups' : 'local-isolated-process',
        fallbackMode: !caps.dockerAvailable,
        specs,
        networkMode: 'none',
        hardening: ['--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user 10001:10001', '--pids-limit=64'],
        plannedDockerArgs,
        exitCode: result.exitCode,
        durationMs: result.durationMs,
        stats: parsedOut,
        stderr: result.stderr
      };
    } finally {
      cleanupBundle(bundleDir);
    }
  }

  async function startLiveSandbox({ project, renderedHtml, requestedSpecs = {} }) {
    const vpsConfig = getVpsConfig() || {};
    const specs = validateSandboxSpecs(requestedSpecs, vpsConfig);
    const caps = await getCapabilities();
    const { sandboxId, bundleDir } = stageBundle(project, renderedHtml);

    let handle;
    try {
      if (caps.dockerAvailable) {
        const hostPort = 34000 + Math.floor(Math.random() * 10000);
        handle = await startDockerLiveServer({ containerName: sandboxId, specs, bundleDir, hostPort });
      } else {
        handle = await startLocalLiveServer({ containerName: sandboxId, specs, bundleDir });
      }
    } catch (err) {
      cleanupBundle(bundleDir);
      throw err;
    }

    const record = {
      containerId: sandboxId,
      projectId: project.id,
      driver: handle.driver,
      fallbackMode: !caps.dockerAvailable,
      specs,
      url: handle.url,
      startedAt: new Date().toISOString(),
      getStats: handle.getStats,
      logs: handle.logs,
      async stop() {
        activeSandboxes.delete(sandboxId);
        await handle.stop();
        cleanupBundle(bundleDir);
      }
    };
    activeSandboxes.set(sandboxId, record);
    return record;
  }

  async function stopAll() {
    const stops = Array.from(activeSandboxes.values()).map((r) => r.stop());
    await Promise.allSettled(stops);
  }

  return {
    getCapabilities,
    validateSpecs: (req) => validateSandboxSpecs(req, getVpsConfig() || {}),
    runStaticPhase,
    startLiveSandbox,
    stopAll,
    listActive: () =>
      Array.from(activeSandboxes.values()).map((r) => ({
        containerId: r.containerId,
        projectId: r.projectId,
        driver: r.driver,
        fallbackMode: r.fallbackMode,
        specs: r.specs,
        startedAt: r.startedAt
      }))
  };
}

// Standalone Sandbox Runner HTTP service (for Docker Compose VPS topology)
if (require.main === module) {
  const PORT = Number(process.env.SANDBOX_PORT || process.env.PORT) || 3300;
  const HOST = process.env.HOST || '0.0.0.0';
  const runner = createSandboxRunner();

  const server = http.createServer(async (req, res) => {
    const url = (req.url || '/').split('?')[0];
    if (url === '/health') {
      const caps = await runner.getCapabilities(true);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, service: 'sandbox-runner', ...caps }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  server.listen(PORT, HOST, () => {
    console.log(`[Pioneer Sandbox Runner] listening on http://${HOST}:${PORT}`);
  });
}

module.exports = { createSandboxRunner };
