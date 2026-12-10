'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { SECURITY_HEADERS } = require('../edge-gate/headers');
const { inspectWaf } = require('../edge-gate/waf');
const { TEMPLATES, buildStandaloneEdgeServer } = require('../edge-gate/renderer');
const { createEdgeRouter, sendJson } = require('../edge-gate/server');
const { sanitizeProjectFiles } = require('../agent-orchestrator/ast-engine');
const { classifyExtension, extractZipProjectFiles, buildPatchedZipBuffer } = require('./zip');

const MAX_BODY_BYTES = 2 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8'
};

function readRawBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        settled = true;
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

async function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  const buf = await readRawBody(req, maxBytes);
  const raw = buf.toString('utf8').trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      const err = new Error('JSON body must be an object');
      err.statusCode = 400;
      throw err;
    }
    return parsed;
  } catch (err) {
    if (err.statusCode) throw err;
    const parseErr = new Error('Malformed JSON payload');
    parseErr.statusCode = 400;
    throw parseErr;
  }
}

function slugifyId(name) {
  const base =
    String(name || 'pioneer-site')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 28) || 'pioneer-site';
  return `${base}-${crypto.randomBytes(3).toString('hex')}`;
}

function normalizeEdgeConfig(input = {}) {
  const minAge = Number(input.minimumAge);
  return {
    ageGateEnabled: input.ageGateEnabled !== undefined ? Boolean(input.ageGateEnabled) : true,
    minimumAge: Number.isInteger(minAge) && minAge >= 13 && minAge <= 99 ? minAge : 18,
    privacyRegion:
      typeof input.privacyRegion === 'string' && input.privacyRegion.trim()
        ? input.privacyRegion.trim().slice(0, 64)
        : 'Global (GDPR + Age)',
    requireConsent: input.requireConsent !== undefined ? Boolean(input.requireConsent) : true
  };
}

function normalizeFortifyConfig(input = {}) {
  return {
    wafEnabled: input.wafEnabled !== undefined ? Boolean(input.wafEnabled) : true,
    strictCsp: input.strictCsp !== undefined ? Boolean(input.strictCsp) : true,
    hstsPreload: input.hstsPreload !== undefined ? Boolean(input.hstsPreload) : true,
    blockBots: input.blockBots !== undefined ? Boolean(input.blockBots) : true,
    corsPolicy:
      input.corsPolicy === 'strict-null' || input.corsPolicy === 'same-origin'
        ? input.corsPolicy
        : 'same-origin'
  };
}

function normalizeInputFiles({ files, code, filename }) {
  if (Array.isArray(files) && files.length > 0) {
    return files
      .filter((f) => f && typeof f.content === 'string')
      .map((f, idx) => ({
        path: String(f.path || f.name || `file-${idx + 1}.js`).replace(/^\/+/, ''),
        kind: f.kind || classifyExtension(f.path || f.name || '') || 'js',
        content: f.content
      }));
  }
  if (files && typeof files === 'object') {
    const out = [];
    if (typeof files.html === 'string' && files.html.trim()) out.push({ path: 'index.html', kind: 'html', content: files.html });
    if (typeof files.js === 'string' && files.js.trim()) out.push({ path: 'app.js', kind: 'js', content: files.js });
    if (typeof files.css === 'string' && files.css.trim()) out.push({ path: 'styles.css', kind: 'css', content: files.css });
    if (out.length > 0) return out;
  }
  if (typeof code === 'string') {
    const fname = typeof filename === 'string' && filename.trim() ? filename.trim() : /^\s*</.test(code) ? 'index.html' : 'app.js';
    const kind = classifyExtension(fname) || (/^\s*</.test(code) ? 'html' : 'js');
    return [{ path: fname, kind, content: code }];
  }
  return [];
}

function seedDefaultProject({ db, vault }) {
  if (db.getProject('velvet-18plus')) return;
  const tpl = TEMPLATES[0];
  const sanitized = sanitizeProjectFiles(tpl.files);
  for (const sec of sanitized.extractedSecrets) {
    const meta = vault.setSecret('velvet-18plus', sec.keyName, sec.value, sec.file);
    delete sec.value;
    sec.maskedPreview = meta.maskedPreview;
  }
  for (const pf of sanitized.perFile) {
    for (const sec of pf.extractedSecrets || []) {
      delete sec.value;
    }
  }
  const now = new Date().toISOString();
  db.upsertProject({
    id: 'velvet-18plus',
    name: tpl.name,
    filename: 'index.html',
    status: 'READY',
    files: tpl.files,
    sanitized,
    edgeConfig: tpl.edgeConfig,
    fortifyConfig: tpl.fortifyConfig,
    sandboxConfig: { ramGb: 2, cpus: 2, policyMode: 'local-capped' },
    verification: { passed: false, checks: [], note: 'Run Security Agent to execute Stage 03 live verification' },
    createdAt: now,
    updatedAt: now
  });
}

function createControlPlaneRouter({ db, vault, sandboxRunner, orchestrator, publicDir, secret }) {
  seedDefaultProject({ db, vault });

  const edge = createEdgeRouter({
    getProject: (id) => db.getProject(id),
    recordWafEvent: (id, ev) => db.recordWafEvent(id, ev),
    secret
  });

  function serializeProject(project) {
    const vaultSecrets = vault.listSecretMetadata(project.id);
    const runs = db.listRunsForProject(project.id);
    return {
      id: project.id,
      name: project.name,
      filename: project.filename,
      status: project.status,
      deployedUrl: `/deployed/${project.id}`,
      files: project.files,
      sanitized: project.sanitized,
      edgeConfig: project.edgeConfig,
      fortifyConfig: project.fortifyConfig,
      sandboxConfig: project.sandboxConfig,
      verification: project.verification,
      vaultSecrets,
      wafEvents: project.wafEvents || [],
      latestRun: runs[0] || null,
      createdAt: project.createdAt,
      updatedAt: project.updatedAt
    };
  }

  async function handleRequest(req, res) {
    const method = (req.method || 'GET').toUpperCase();
    const rawUrl = req.url || '/';
    const userAgent = (req.headers && req.headers['user-agent']) || '';

    let parsedUrl;
    try {
      parsedUrl = new URL(rawUrl, 'http://pioneer.local');
    } catch {
      return sendJson(res, 400, { error: 'Invalid request URL' });
    }
    const pathname = parsedUrl.pathname;

    // Deployed site & probe endpoints manage their own WAF policy/logging
    const isDeployedRoute = pathname.startsWith('/deployed/');
    const isProbeRoute = pathname === '/api/waf/probe' || /^\/api\/sites\/[^/]+\/probe$/.test(pathname);
    if (!isDeployedRoute && !isProbeRoute) {
      const wafCheck = inspectWaf({ url: rawUrl, userAgent });
      if (!wafCheck.allowed) {
        return sendJson(res, 403, wafCheck, { 'X-Pioneer-WAF': wafCheck.rule });
      }
    }

    if (edge.handleDeployedRoute(req, res, rawUrl, pathname)) {
      return;
    }

    // Health & Capabilities
    if (pathname === '/api/health' && method === 'GET') {
      const caps = await sandboxRunner.getCapabilities();
      return sendJson(res, 200, {
        ok: true,
        engine: 'Project Pioneer v2',
        tls: 'TLS 1.3',
        waf: 'ACTIVE',
        ast: 'Babel + parse5 + PostCSS',
        sandbox: caps
      });
    }

    if (pathname === '/api/sandbox/capabilities' && method === 'GET') {
      const caps = await sandboxRunner.getCapabilities(true);
      return sendJson(res, 200, caps);
    }

    if (pathname === '/api/templates' && method === 'GET') {
      return sendJson(res, 200, { templates: TEMPLATES });
    }

    // Future VPS Scaling Configuration
    if (pathname === '/api/vps' && method === 'GET') {
      const vps = db.getSetting('vps_config', {
        connected: process.env.VPS_CONNECTED === 'true',
        endpointUrl: process.env.VPS_ENDPOINT_URL || '',
        domain: process.env.VPS_DOMAIN || '',
        maxRamGb: Number(process.env.VPS_MAX_RAM_GB) || 32,
        maxCpus: Number(process.env.VPS_MAX_CPUS) || 16
      });
      const caps = await sandboxRunner.getCapabilities(true);
      return sendJson(res, 200, {
        vps: { ...vps, hasAuthToken: Boolean(vps.authToken || process.env.VPS_AUTH_TOKEN) },
        policy: caps.policy
      });
    }

    if (pathname === '/api/vps' && method === 'PUT') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.statusCode || 400, { error: err.message });
      }
      const prev = db.getSetting('vps_config', {});
      const maxRam = Math.max(4, Math.min(128, Number(body.maxRamGb) || prev.maxRamGb || 32));
      const maxCpus = Math.max(4, Math.min(64, Number(body.maxCpus) || prev.maxCpus || 16));
      const updated = {
        connected: Boolean(body.connected),
        endpointUrl: typeof body.endpointUrl === 'string' ? body.endpointUrl.trim().slice(0, 240) : prev.endpointUrl || '',
        domain: typeof body.domain === 'string' ? body.domain.trim().slice(0, 120) : prev.domain || '',
        maxRamGb: maxRam,
        maxCpus: maxCpus,
        authToken: typeof body.authToken === 'string' && body.authToken.trim() ? body.authToken.trim() : prev.authToken || ''
      };
      db.setSetting('vps_config', updated);
      const caps = await sandboxRunner.getCapabilities(true);
      return sendJson(res, 200, {
        ok: true,
        vps: { ...updated, authToken: undefined, hasAuthToken: Boolean(updated.authToken) },
        policy: caps.policy
      });
    }

    // Projects list
    if (pathname === '/api/projects' && method === 'GET') {
      const projects = db.listProjects().map((p) => ({
        id: p.id,
        name: p.name,
        status: p.status,
        deployedUrl: `/deployed/${p.id}`,
        score: p.sanitized.score,
        findingsCount: p.sanitized.findings ? p.sanitized.findings.length : 0,
        sandboxConfig: p.sandboxConfig,
        updatedAt: p.updatedAt
      }));
      return sendJson(res, 200, { projects });
    }

    // Ingest & launch autonomous Agent Run
    if (pathname === '/api/projects/ingest' && method === 'POST') {
      const contentType = String((req.headers && req.headers['content-type']) || '').toLowerCase();
      let filename = parsedUrl.searchParams.get('filename') || (req.headers && req.headers['x-filename']) || 'upload.html';
      let body = {};
      let rawBuffer = null;

      if (contentType.includes('application/json') || !contentType) {
        try {
          body = await readJsonBody(req);
        } catch (err) {
          return sendJson(res, err.statusCode || 400, { error: err.message });
        }
        if (typeof body.filename === 'string' && body.filename.trim()) {
          filename = body.filename.trim().slice(0, 120);
        }
        if (typeof body.contentBase64 === 'string' && body.contentBase64.trim()) {
          rawBuffer = Buffer.from(body.contentBase64.trim(), 'base64');
        }
      } else {
        try {
          rawBuffer = await readRawBody(req);
        } catch (err) {
          return sendJson(res, err.statusCode || 400, { error: err.message });
        }
      }

      try {
        let projectFiles = [];
        const isZipHeader =
          rawBuffer && rawBuffer.length >= 4 && rawBuffer[0] === 0x50 && rawBuffer[1] === 0x4b && rawBuffer[2] === 0x03 && rawBuffer[3] === 0x04;
        const isZipName = String(filename).toLowerCase().endsWith('.zip');

        if (isZipHeader || (isZipName && rawBuffer)) {
          projectFiles = extractZipProjectFiles(rawBuffer);
        } else if (rawBuffer && !body.code && !body.files) {
          const text = rawBuffer.toString('utf8');
          projectFiles = normalizeInputFiles({ code: text, filename });
        } else {
          projectFiles = normalizeInputFiles({ files: body.files, code: body.code, filename });
        }

        if (projectFiles.length === 0) {
          return sendJson(res, 400, { error: 'Provide project files, code string, or a valid .zip bundle' });
        }

        const requestedSpecs = {
          ramGb: body.sandboxConfig ? body.sandboxConfig.ramGb : parsedUrl.searchParams.get('ramGb'),
          cpus: body.sandboxConfig ? body.sandboxConfig.cpus : parsedUrl.searchParams.get('cpus')
        };
        const validatedSpecs = sandboxRunner.validateSpecs(requestedSpecs);

        const cleanName =
          typeof body.name === 'string' && body.name.trim()
            ? body.name.trim().slice(0, 80)
            : filename.replace(/\.(zip|html|js|ts|css)$/i, '') || 'Pioneer Project';
        const projectId =
          typeof body.id === 'string' && /^[a-z0-9-]+$/i.test(body.id.trim())
            ? body.id.trim()
            : slugifyId(cleanName);

        const initialSanitized = sanitizeProjectFiles(projectFiles);
        for (const sec of initialSanitized.extractedSecrets) {
          const meta = vault.setSecret(projectId, sec.keyName, sec.value, sec.file);
          delete sec.value;
          sec.maskedPreview = meta.maskedPreview;
        }
        for (const pf of initialSanitized.perFile) {
          for (const sec of pf.extractedSecrets || []) {
            delete sec.value;
          }
        }
        const now = new Date().toISOString();
        const existing = db.getProject(projectId);

        const project = db.upsertProject({
          id: projectId,
          name: cleanName,
          filename,
          status: 'RUNNING',
          files: projectFiles,
          sanitized: initialSanitized,
          edgeConfig: normalizeEdgeConfig(body.edgeConfig),
          fortifyConfig: normalizeFortifyConfig(body.fortifyConfig),
          sandboxConfig: validatedSpecs,
          verification: { passed: false, checks: [] },
          createdAt: existing ? existing.createdAt : now,
          updatedAt: now
        });

        const run = await orchestrator.executeRun(project.id, validatedSpecs);
        return sendJson(res, 202, {
          accepted: true,
          runId: run.id,
          project: serializeProject(project)
        });
      } catch (err) {
        const status = err instanceof RangeError ? 413 : 400;
        return sendJson(res, status, { error: err.message });
      }
    }

    // Project-specific routes: /api/projects/:id[/:action]
    const projMatch = pathname.match(/^\/api\/projects\/([a-zA-Z0-9-]+)(?:\/([a-zA-Z0-9-]+))?$/);
    if (projMatch) {
      const projectId = projMatch[1];
      const action = projMatch[2] || '';
      const project = db.getProject(projectId);
      if (!project) {
        return sendJson(res, 404, { error: `Project "${projectId}" not found` });
      }

      if (!action && method === 'GET') {
        return sendJson(res, 200, { project: serializeProject(project) });
      }

      if (!action && method === 'PATCH') {
        let body;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          return sendJson(res, err.statusCode || 400, { error: err.message });
        }
        if (typeof body.name === 'string' && body.name.trim()) {
          project.name = body.name.trim().slice(0, 80);
        }
        if (body.edgeConfig && typeof body.edgeConfig === 'object') {
          project.edgeConfig = normalizeEdgeConfig({ ...project.edgeConfig, ...body.edgeConfig });
        }
        if (body.fortifyConfig && typeof body.fortifyConfig === 'object') {
          project.fortifyConfig = normalizeFortifyConfig({ ...project.fortifyConfig, ...body.fortifyConfig });
        }
        if (body.sandboxConfig && typeof body.sandboxConfig === 'object') {
          try {
            project.sandboxConfig = sandboxRunner.validateSpecs(body.sandboxConfig);
          } catch (err) {
            return sendJson(res, 400, { error: err.message });
          }
        }
        project.updatedAt = new Date().toISOString();
        const saved = db.upsertProject(project);
        return sendJson(res, 200, { project: serializeProject(saved) });
      }

      if (action === 'run' && method === 'POST') {
        let body = {};
        try {
          body = await readJsonBody(req);
        } catch (err) {
          return sendJson(res, err.statusCode || 400, { error: err.message });
        }
        try {
          const specs = sandboxRunner.validateSpecs(body.sandboxConfig || project.sandboxConfig || {});
          if (body.files) {
            project.files = normalizeInputFiles({ files: body.files, filename: project.filename });
            db.upsertProject(project);
          }
          const run = await orchestrator.executeRun(project.id, specs);
          return sendJson(res, 202, { accepted: true, runId: run.id, projectId: project.id, sandboxConfig: specs });
        } catch (err) {
          return sendJson(res, 400, { error: err.message });
        }
      }

      if (action === 'export' && method === 'GET') {
        const format = parsedUrl.searchParams.get('format') || 'zip';
        const safeSlug = project.id.replace(/[^a-z0-9-_]/gi, '-');
        if (format === 'bundle') {
          const content = buildStandaloneEdgeServer(project);
          const buf = Buffer.from(content, 'utf8');
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/javascript; charset=utf-8',
            'Content-Length': String(buf.length),
            'Content-Disposition': `attachment; filename="${safeSlug}-edge-server.js"`,
            'Cache-Control': 'no-store'
          });
          res.end(buf);
          return;
        }
        const vaultSecrets = vault.listSecretMetadata(project.id);
        const edgeBundle = buildStandaloneEdgeServer(project);
        const zipBuf = buildPatchedZipBuffer(project, vaultSecrets, edgeBundle);
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'application/zip',
          'Content-Length': String(zipBuf.length),
          'Content-Disposition': `attachment; filename="${safeSlug}-patched.zip"`,
          'Cache-Control': 'no-store'
        });
        res.end(zipBuf);
        return;
      }

      if (action === 'deploy-vps' && method === 'POST') {
        const vps = db.getSetting('vps_config', {});
        if (vps.connected && vps.endpointUrl) {
          try {
            const headers = { 'Content-Type': 'application/json' };
            if (vps.authToken) headers.Authorization = `Bearer ${vps.authToken}`;
            const remoteRes = await fetch(vps.endpointUrl, {
              method: 'POST',
              headers,
              body: JSON.stringify({
                projectId: project.id,
                name: project.name,
                edgeConfig: project.edgeConfig,
                fortifyConfig: project.fortifyConfig,
                files: project.sanitized.perFile.map((f) => ({ path: f.path, kind: f.kind, content: f.patched }))
              })
            });
            return sendJson(res, remoteRes.ok ? 200 : 502, {
              mode: 'remote-webhook',
              delivered: remoteRes.ok,
              remoteStatus: remoteRes.status,
              endpointUrl: vps.endpointUrl
            });
          } catch (err) {
            return sendJson(res, 502, { mode: 'remote-webhook', delivered: false, error: err.message });
          }
        }
        return sendJson(res, 200, {
          mode: 'vps-bundle-ready',
          projectId: project.id,
          exportZipUrl: `/api/projects/${encodeURIComponent(project.id)}/export?format=zip`,
          edgeBundleUrl: `/api/projects/${encodeURIComponent(project.id)}/export?format=bundle`,
          commands: [
            'git clone <your-repo> pioneer && cd pioneer',
            'cp .env.example .env && bash scripts/vps-setup.sh',
            `# Or run exported standalone edge bundle: node ${project.id}-edge-server.js`
          ]
        });
      }

      return sendJson(res, 405, { error: 'Method or action not allowed' });
    }

    // Agent Run status + SSE streaming
    const runMatch = pathname.match(/^\/api\/runs\/([a-zA-Z0-9-]+)(?:\/(events))?$/);
    if (runMatch && method === 'GET') {
      const runId = runMatch[1];
      const isEvents = runMatch[2] === 'events';
      const run = db.getAgentRun(runId);
      if (!run) return sendJson(res, 404, { error: `Run "${runId}" not found` });

      if (!isEvents) {
        return sendJson(res, 200, { run });
      }

      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no'
      });

      const sendSse = (evName, payload) => {
        res.write(`event: ${evName}\ndata: ${JSON.stringify(payload)}\n\n`);
      };

      for (const ev of run.events) {
        sendSse('agent', ev);
      }
      if (run.status === 'COMPLETE' || run.status === 'FAILED') {
        sendSse('done', { runId: run.id, status: run.status });
        res.end();
        return;
      }

      const unsubscribe = orchestrator.subscribe(runId, (ev) => {
        sendSse('agent', ev);
        if (ev.type === 'verdict' || ev.type === 'error') {
          sendSse('done', { runId, status: ev.passed ? 'COMPLETE' : 'FAILED' });
          unsubscribe();
          res.end();
        }
      });

      const heartbeat = setInterval(() => {
        res.write(': ping\n\n');
      }, 15000);

      req.on('close', () => {
        clearInterval(heartbeat);
        unsubscribe();
      });
      return;
    }

    // Site Edge Gate APIs: /api/sites/:id/{verify,revoke,payload,probe}
    const siteApiMatch = pathname.match(/^\/api\/sites\/([a-zA-Z0-9-]+)\/(verify|revoke|payload|probe)$/);
    if (siteApiMatch) {
      const siteId = siteApiMatch[1];
      const action = siteApiMatch[2];
      const project = db.getProject(siteId);
      if (!project) return sendJson(res, 404, { error: `Deployed site "${siteId}" not found` });

      if (action === 'verify' && method === 'POST') {
        let body;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          return sendJson(res, err.statusCode || 400, { error: err.message });
        }
        const minAge = (project.edgeConfig && project.edgeConfig.minimumAge) || 18;
        const ageConfirmed = body.ageConfirmed === true;
        const consentAccepted = project.edgeConfig.requireConsent
          ? body.consentAccepted === true
          : body.consentAccepted !== false;

        let birthYearValid = true;
        if (body.birthYear !== undefined && body.birthYear !== null && body.birthYear !== '') {
          const yr = Number(body.birthYear);
          const currentYear = new Date().getUTCFullYear();
          if (!Number.isInteger(yr) || yr < 1900 || currentYear - yr < minAge) {
            birthYearValid = false;
          }
        }

        if (!ageConfirmed || !consentAccepted || !birthYearValid) {
          return sendJson(
            res,
            403,
            {
              verified: false,
              bytesDelivered: 0,
              error: `Signed token denied: ${minAge}+ age verification and privacy consent are required.`
            },
            {
              'Set-Cookie': 'pioneer_site_token=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
              'X-Pioneer-Edge': 'PAYLOAD-NEVER-SENT'
            }
          );
        }

        const { token, payload } = edge.issueToken(
          {
            ageVerified: true,
            consent: true,
            siteId: project.id,
            minimumAge: minAge,
            ttlSeconds: 3600
          },
          secret
        );

        return sendJson(
          res,
          200,
          {
            verified: true,
            siteId: project.id,
            minimumAge: minAge,
            tokenPreview: `${token.slice(0, 18)}…${token.slice(-8)}`,
            expiresAt: new Date(payload.exp * 1000).toISOString(),
            claims: payload
          },
          {
            'Set-Cookie': `pioneer_site_token=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600`,
            'X-Pioneer-Edge': 'TOKEN-ISSUED'
          }
        );
      }

      if (action === 'revoke' && method === 'POST') {
        return sendJson(
          res,
          200,
          { verified: false, siteId: project.id, bytesDelivered: 0, status: 'TOKEN_REVOKED' },
          {
            'Set-Cookie': 'pioneer_site_token=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
            'X-Pioneer-Edge': 'PAYLOAD-NEVER-SENT'
          }
        );
      }

      if (action === 'payload' && (method === 'GET' || method === 'HEAD')) {
        edge.handlePayloadCheck(req, res, project);
        return;
      }

      if (action === 'probe' && method === 'POST') {
        let body;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          return sendJson(res, err.statusCode || 400, { error: err.message });
        }
        const probeUrl = typeof body.url === 'string' && body.url ? body.url : `/deployed/${project.id}`;
        const probePayload = typeof body.payload === 'string' ? body.payload : '';
        const probeUa = typeof body.userAgent === 'string' ? body.userAgent : userAgent;

        let probeResult = inspectWaf({ url: probeUrl, payload: probePayload, userAgent: probeUa });
        if (!project.fortifyConfig.wafEnabled) {
          probeResult = {
            allowed: true,
            status: 200,
            action: 'BYPASSED (WAF OFF)',
            banner: 'WAF DISABLED BY SITE CONFIG',
            rule: 'WAF-DISABLED',
            reason: 'Layer-7 WAF is disabled on this deployed site',
            layer: 'LAYER-7 WAF'
          };
        } else if (!project.fortifyConfig.blockBots && probeResult.rule === 'WAF-BOT-01') {
          probeResult = {
            allowed: true,
            status: 200,
            action: 'PASS',
            banner: 'VISITOR // VERIFIED',
            rule: 'WAF-PASS-00',
            reason: 'Bot blocking disabled in site policy',
            layer: 'LAYER-7 WAF'
          };
        }

        db.recordWafEvent(project.id, {
          source: 'SIMULATOR',
          target: probeUrl,
          vector: probePayload || probeUa,
          rule: probeResult.rule,
          action: probeResult.action,
          status: probeResult.status,
          reason: probeResult.reason
        });

        return sendJson(
          res,
          probeResult.status,
          { ...probeResult, wafEvents: db.listWafEvents(project.id) },
          { 'X-Pioneer-WAF': probeResult.rule }
        );
      }
    }

    if (pathname === '/api/waf/probe' && method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(res, err.statusCode || 400, { error: err.message });
      }
      const probeResult = inspectWaf({
        url: typeof body.url === 'string' ? body.url : '',
        payload: typeof body.payload === 'string' ? body.payload : '',
        userAgent: typeof body.userAgent === 'string' ? body.userAgent : userAgent
      });
      return sendJson(res, probeResult.status, probeResult, { 'X-Pioneer-WAF': probeResult.rule });
    }

    // Static assets
    if (method !== 'GET' && method !== 'HEAD') {
      return sendJson(res, 405, { error: 'Method not allowed' });
    }

    let decodedPath;
    try {
      decodedPath = decodeURIComponent(pathname);
    } catch {
      return sendJson(res, 400, { error: 'Invalid path encoding' });
    }

    const relativePath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const resolvedPath = path.resolve(publicDir, relativePath);
    if (!resolvedPath.startsWith(publicDir + path.sep) && resolvedPath !== publicDir) {
      return sendJson(res, 403, {
        allowed: false,
        action: 'BLOCKED',
        banner: 'APP // MALICIOUS — BLOCKED',
        rule: 'WAF-TRAVERSAL-01'
      });
    }

    try {
      const stat = fs.statSync(resolvedPath);
      if (!stat.isFile()) return sendJson(res, 404, { error: 'Not found' });
      const ext = path.extname(resolvedPath).toLowerCase();
      const contentType = MIME_TYPES[ext] || 'application/octet-stream';
      const content = fs.readFileSync(resolvedPath);
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': contentType,
        'Content-Length': String(content.length),
        'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=300'
      });
      res.end(method === 'HEAD' ? undefined : content);
    } catch {
      return sendJson(res, 404, { error: 'Not found' });
    }
  }

  return { handleRequest };
}

module.exports = { createControlPlaneRouter };
