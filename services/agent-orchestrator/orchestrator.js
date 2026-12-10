'use strict';

const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { sanitizeProjectFiles } = require('./ast-engine');
const { runLiveVerificationSuite } = require('./verifier');
const { renderUnlockedSiteHtml } = require('../edge-gate/renderer');

function createAgentOrchestrator({ db, vault, sandboxRunner, getBaseUrl }) {
  const emitter = new EventEmitter();
  emitter.setMaxListeners(100);

  function emitRunEvent(run, event) {
    const entry = {
      id: run.events.length + 1,
      timestamp: new Date().toISOString(),
      ...event
    };
    run.events.push(entry);
    db.upsertAgentRun(run);
    emitter.emit(`run:${run.id}`, entry);
    return entry;
  }

  async function executeRun(projectId, requestedSpecs = {}) {
    const project = db.getProject(projectId);
    if (!project) throw new Error(`Project "${projectId}" not found`);

    const runId = `run-${crypto.randomBytes(5).toString('hex')}`;
    const run = {
      id: runId,
      projectId: project.id,
      status: 'RUNNING',
      currentStage: '01-SANITIZE',
      events: [],
      sandboxTelemetry: {},
      startedAt: new Date().toISOString(),
      completedAt: null
    };
    db.upsertAgentRun(run);

    // Execute asynchronously so HTTP caller receives runId immediately and subscribes via SSE
    setImmediate(async () => {
      let liveSandbox = null;
      try {
        emitRunEvent(run, {
          type: 'stage',
          stage: '01-SANITIZE',
          tool: 'agent.start',
          message: `Initialized security pipeline for "${project.name}" (${project.files.length} file(s))`
        });

        // 1. AST + SAST Mutation
        emitRunEvent(run, {
          type: 'tool',
          stage: '01-SANITIZE',
          tool: 'ast.parse_and_mutate',
          message: 'Parsing JS/TS (Babel), HTML5 (parse5), and CSS (PostCSS) ASTs...'
        });

        const sanitized = sanitizeProjectFiles(project.files);

        // 2. Encrypt extracted secrets into AES-256-GCM vault and strip plaintext values from stored state
        for (const secretItem of sanitized.extractedSecrets) {
          const meta = vault.setSecret(project.id, secretItem.keyName, secretItem.value, secretItem.file);
          delete secretItem.value;
          secretItem.maskedPreview = meta.maskedPreview;
          emitRunEvent(run, {
            type: 'tool',
            stage: '01-SANITIZE',
            tool: 'vault.encrypt',
            message: `AES-256-GCM vaulted "${meta.keyName}" (${meta.maskedPreview}) from ${secretItem.file}:${secretItem.line}`
          });
        }
        for (const pf of sanitized.perFile) {
          for (const sec of pf.extractedSecrets || []) {
            delete sec.value;
          }
        }

        emitRunEvent(run, {
          type: 'metric',
          stage: '01-SANITIZE',
          tool: 'sast.score',
          message: `AST remediation complete: ${sanitized.findings.length} finding(s), grade ${sanitized.score.gradeBefore} (${sanitized.score.before}) → ${sanitized.score.gradeAfter} (${sanitized.score.after})`,
          data: { score: sanitized.score, findingsCount: sanitized.findings.length }
        });

        // Update project with sanitized AST output
        project.sanitized = sanitized;
        project.status = 'VERIFYING';
        project.updatedAt = new Date().toISOString();
        db.upsertProject(project);

        // 3. Stage 01 Sandbox static check (--network=none)
        run.currentStage = '02-ENFORCE';
        emitRunEvent(run, {
          type: 'stage',
          stage: '02-ENFORCE',
          tool: 'sandbox.spawn_static',
          message: `Launching network-isolated sandbox (${requestedSpecs.ramGb || 2} GB RAM, ${requestedSpecs.cpus || 2} vCPU, --network=none)...`
        });

        const staticRes = await sandboxRunner.runStaticPhase({
          project,
          requestedSpecs
        });

        run.sandboxTelemetry = {
          containerId: staticRes.containerId,
          driver: staticRes.driver,
          fallbackMode: staticRes.fallbackMode,
          specs: staticRes.specs,
          staticExitCode: staticRes.exitCode,
          staticDurationMs: staticRes.durationMs,
          staticStats: staticRes.stats,
          hardening: staticRes.hardening
        };
        project.sandboxConfig = staticRes.specs;
        db.upsertProject(project);

        emitRunEvent(run, {
          type: 'telemetry',
          stage: '02-ENFORCE',
          tool: 'sandbox.static_result',
          message: `Static sandbox ${staticRes.containerId} exited (${staticRes.exitCode}) in ${staticRes.durationMs}ms [${staticRes.driver}]`,
          data: run.sandboxTelemetry
        });

        if (staticRes.exitCode !== 0) {
          throw new Error(`Static sandbox check failed with exit code ${staticRes.exitCode}: ${staticRes.stderr}`);
        }

        // 4. Stage 02 Edge Gate configuration
        emitRunEvent(run, {
          type: 'tool',
          stage: '02-ENFORCE',
          tool: 'edge.configure_gate',
          message: project.edgeConfig.ageGateEnabled
            ? `Edge Gate armed (${project.edgeConfig.minimumAge}+ HMAC-SHA256 cookie, 0 bytes before token)`
            : 'Edge Gate configured in open mode (policy toggle)'
        });

        // 5. Stage 03 Live Sandbox + Perimeter Verification
        run.currentStage = '03-FORTIFY';
        emitRunEvent(run, {
          type: 'stage',
          stage: '03-FORTIFY',
          tool: 'sandbox.spawn_live',
          message: 'Starting isolated live HTTP playground container for Stage 03 perimeter verification...'
        });

        const renderedHtml = renderUnlockedSiteHtml(project);
        liveSandbox = await sandboxRunner.startLiveSandbox({
          project,
          renderedHtml,
          requestedSpecs
        });

        const baseUrl = getBaseUrl();
        emitRunEvent(run, {
          type: 'tool',
          stage: '03-FORTIFY',
          tool: 'verifier.http_probes',
          message: `Running live security headers, 0-byte edge gate, and Layer-7 WAF attack suite against ${baseUrl}...`
        });

        const verification = await runLiveVerificationSuite({
          baseUrl,
          project,
          sandboxHandle: liveSandbox
        });

        const liveStats = await liveSandbox.getStats();
        run.sandboxTelemetry = {
          ...run.sandboxTelemetry,
          liveContainerId: liveSandbox.containerId,
          liveStats,
          liveLogs: liveSandbox.logs
        };

        for (const chk of verification.checks) {
          emitRunEvent(run, {
            type: 'check',
            stage: '03-FORTIFY',
            tool: `probe.${chk.id}`,
            passed: chk.passed,
            message: `${chk.passed ? 'PASS' : 'FAIL'} · ${chk.label} — ${chk.detail}`
          });
        }

        project.verification = verification;
        project.status = verification.passed ? 'LIVE' : 'FAILED';
        project.updatedAt = new Date().toISOString();
        db.upsertProject(project);

        run.status = verification.passed ? 'COMPLETE' : 'FAILED';
        run.completedAt = new Date().toISOString();
        emitRunEvent(run, {
          type: 'verdict',
          stage: '03-FORTIFY',
          tool: 'agent.verdict',
          passed: verification.passed,
          message: verification.passed
            ? `VERDICT: LIVE (${verification.passedCount}/${verification.totalCount} perimeter checks passed)`
            : `VERDICT: FAILED (${verification.passedCount}/${verification.totalCount} checks passed)`,
          data: {
            projectStatus: project.status,
            verification,
            score: project.sanitized.score,
            sandboxTelemetry: run.sandboxTelemetry
          }
        });
      } catch (err) {
        project.status = 'FAILED';
        project.verification = {
          passed: false,
          error: err.message,
          verifiedAt: new Date().toISOString(),
          checks: []
        };
        project.updatedAt = new Date().toISOString();
        db.upsertProject(project);

        run.status = 'FAILED';
        run.completedAt = new Date().toISOString();
        emitRunEvent(run, {
          type: 'error',
          stage: run.currentStage,
          tool: 'agent.error',
          passed: false,
          message: `Agent run failed: ${err.message}`
        });
      } finally {
        if (liveSandbox) {
          await liveSandbox.stop().catch(() => {});
        }
      }
    });

    return run;
  }

  return {
    emitter,
    executeRun,
    subscribe(runId, listener) {
      const channel = `run:${runId}`;
      emitter.on(channel, listener);
      return () => emitter.off(channel, listener);
    }
  };
}

module.exports = { createAgentOrchestrator };
