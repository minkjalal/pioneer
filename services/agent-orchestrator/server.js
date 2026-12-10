'use strict';

const http = require('node:http');
const { sanitizeProjectFiles } = require('./ast-engine');

// Standalone Agent Orchestrator HTTP entrypoint (used in Docker Compose VPS topology)
if (require.main === module) {
  const PORT = Number(process.env.AGENT_PORT || process.env.PORT) || 3200;
  const HOST = process.env.HOST || '0.0.0.0';

  const server = http.createServer(async (req, res) => {
    const url = (req.url || '/').split('?')[0];
    if (url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, service: 'agent-orchestrator', ast: 'babel+parse5+postcss' }));
      return;
    }
    if (url === '/analyze' && req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          const result = sanitizeProjectFiles(body.files || []);
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify(result));
        } catch (err) {
          res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  server.listen(PORT, HOST, () => {
    console.log(`[Pioneer Agent Orchestrator] listening on http://${HOST}:${PORT}`);
  });
}
