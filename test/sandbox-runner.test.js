'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { validateSandboxSpecs, getResourcePolicy } = require('../services/sandbox-runner/resource-policy');
const { buildDockerRunArgs } = require('../services/sandbox-runner/docker-driver');
const { createSandboxRunner } = require('../services/sandbox-runner/server');

test('Resource policy enforces 2-4 GB RAM and 2-4 vCPU locally and unlocks scaling when VPS connected', () => {
  const localSpecs = validateSandboxSpecs({ ramGb: 4, cpus: 3 });
  assert.equal(localSpecs.ramGb, 4);
  assert.equal(localSpecs.ramMb, 4096);
  assert.equal(localSpecs.cpus, 3);
  assert.equal(localSpecs.policyMode, 'local-capped');

  assert.throws(() => validateSandboxSpecs({ ramGb: 1, cpus: 2 }), RangeError);
  assert.throws(() => validateSandboxSpecs({ ramGb: 8, cpus: 2 }), RangeError);
  assert.throws(() => validateSandboxSpecs({ ramGb: 2, cpus: 1 }), RangeError);
  assert.throws(() => validateSandboxSpecs({ ramGb: 2, cpus: 8 }), RangeError);

  const vpsPolicy = getResourcePolicy({ connected: true, maxRamGb: 32, maxCpus: 16 });
  assert.equal(vpsPolicy.mode, 'vps-scaled');
  assert.ok(vpsPolicy.ramOptionsGb.includes(16));
  assert.ok(vpsPolicy.cpuOptions.includes(8));

  const scaled = validateSandboxSpecs({ ramGb: 16, cpus: 8 }, { connected: true, maxRamGb: 32, maxCpus: 16 });
  assert.equal(scaled.ramGb, 16);
  assert.equal(scaled.cpus, 8);
  assert.equal(scaled.policyMode, 'vps-scaled');
});

test('Docker driver builds strict hardened cgroup flags', () => {
  const args = buildDockerRunArgs({
    containerName: 'pioneer-sbx-test',
    ramGb: 3,
    cpus: 4,
    networkMode: 'none',
    workDir: '/tmp/bundle',
    cmd: ['node', '/app/container-worker.js', '--mode=static']
  });

  assert.ok(args.includes('--memory=3g'));
  assert.ok(args.includes('--memory-swap=3g'));
  assert.ok(args.includes('--cpus=4'));
  assert.ok(args.includes('--network=none'));
  assert.ok(args.includes('--read-only'));
  assert.ok(args.includes('--cap-drop=ALL'));
  assert.ok(args.includes('--security-opt=no-new-privileges'));
  assert.ok(args.includes('10001:10001'));
  assert.ok(args.includes('--pids-limit=64'));
});

test('Sandbox Runner executes static phase and live isolated HTTP smoke server with telemetry', async () => {
  const runner = createSandboxRunner();
  const project = {
    id: 'sbx-test-proj',
    name: 'Sandbox Test',
    edgeConfig: { ageGateEnabled: true, minimumAge: 18 },
    fortifyConfig: { wafEnabled: true },
    sanitized: {
      perFile: [
        { path: 'index.html', kind: 'html', patched: '<!doctype html><html><body><h1>Sandbox Live</h1></body></html>' },
        { path: 'app.js', kind: 'js', patched: 'const x = 42;' }
      ]
    }
  };

  const staticRes = await runner.runStaticPhase({ project, requestedSpecs: { ramGb: 2, cpus: 2 } });
  assert.equal(staticRes.exitCode, 0);
  assert.equal(staticRes.specs.ramGb, 2);
  assert.equal(staticRes.specs.cpus, 2);
  assert.equal(staticRes.networkMode, 'none');
  assert.ok(staticRes.stats && staticRes.stats.filesChecked === 2);

  const live = await runner.startLiveSandbox({
    project,
    renderedHtml: '<!doctype html><html><body><h1>Sandbox Live</h1></body></html>',
    requestedSpecs: { ramGb: 3, cpus: 2 }
  });

  try {
    const res = await fetch(`${live.url}/`);
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.match(html, /Sandbox Live/);

    const stats = await live.getStats();
    assert.ok(stats && typeof stats.rssMb === 'number' && stats.rssMb > 0);
  } finally {
    await live.stop();
  }
  assert.equal(runner.listActive().length, 0);
});
