'use strict';

const http = require('node:http');
const path = require('node:path');
const { createDatabase } = require('./db');
const { createSecretVault } = require('./vault');
const { createDefaultSecret } = require('../edge-gate/token');
const { createSandboxRunner } = require('../sandbox-runner/server');
const { createAgentOrchestrator } = require('../agent-orchestrator/orchestrator');
const { createControlPlaneRouter } = require('./routes');

function createPlatformServer(options = {}) {
  const dataDir = options.dataDir !== undefined ? options.dataDir : process.env.PIONEER_DATA_DIR || path.join(__dirname, '..', '..', 'data');
  const publicDir = path.resolve(options.publicDir || path.join(__dirname, '..', '..', 'public'));
  const secret = options.secret || createDefaultSecret();
  const db = options.db || createDatabase(dataDir);
  const vault = createSecretVault({ masterKey: options.vaultKey || process.env.PIONEER_VAULT_KEY || secret, db });

  const sandboxRunner = createSandboxRunner({
    getVpsConfig: () =>
      db.getSetting('vps_config', {
        connected: process.env.VPS_CONNECTED === 'true',
        endpointUrl: process.env.VPS_ENDPOINT_URL || '',
        domain: process.env.VPS_DOMAIN || '',
        maxRamGb: Number(process.env.VPS_MAX_RAM_GB) || 32,
        maxCpus: Number(process.env.VPS_MAX_CPUS) || 16
      })
  });

  let activeBaseUrl = options.baseUrl || 'http://127.0.0.1:3000';
  const orchestrator = createAgentOrchestrator({
    db,
    vault,
    sandboxRunner,
    getBaseUrl: () => activeBaseUrl
  });

  const router = createControlPlaneRouter({
    db,
    vault,
    sandboxRunner,
    orchestrator,
    publicDir,
    secret
  });

  const server = http.createServer((req, res) => {
    router.handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'Internal server error' }));
      } else {
        res.end();
      }
      console.error('[pioneer-control-plane] unhandled error:', err);
    });
  });

  return {
    server,
    db,
    vault,
    sandboxRunner,
    orchestrator,
    setBaseUrl(url) {
      activeBaseUrl = url;
    },
    async close() {
      await sandboxRunner.stopAll();
      await new Promise((resolve) => server.close(() => resolve()));
      db.close();
    }
  };
}

if (require.main === module) {
  const PORT = Number(process.env.PORT) || 3000;
  const HOST = process.env.HOST || '127.0.0.1';
  const platform = createPlatformServer();
  platform.server.listen(PORT, HOST, () => {
    const addr = platform.server.address();
    const bindHost = HOST === '0.0.0.0' ? '127.0.0.1' : HOST;
    platform.setBaseUrl(`http://${bindHost}:${addr.port}`);
    console.log(`[Project Pioneer v2] Studio & Control Plane listening at http://${bindHost}:${addr.port}`);
  });
}

module.exports = { createPlatformServer };
