'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

function createDatabase(dataDir = process.env.PIONEER_DATA_DIR || path.join(process.cwd(), 'data')) {
  const isMemory = dataDir === ':memory:';
  let dbPath = ':memory:';
  if (!isMemory) {
    fs.mkdirSync(dataDir, { recursive: true });
    dbPath = path.join(dataDir, 'pioneer.db');
  }

  const db = new DatabaseSync(dbPath);
  if (!isMemory) {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS projects (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      filename TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      files_json TEXT NOT NULL,
      sanitized_json TEXT NOT NULL,
      edge_config_json TEXT NOT NULL,
      fortify_config_json TEXT NOT NULL,
      sandbox_config_json TEXT NOT NULL,
      verification_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault_secrets (
      project_id TEXT NOT NULL,
      key_name TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      masked_preview TEXT NOT NULL,
      source_file TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL,
      PRIMARY KEY (project_id, key_name)
    );

    CREATE TABLE IF NOT EXISTS agent_runs (
      id TEXT PRIMARY KEY,
      project_id TEXT NOT NULL,
      status TEXT NOT NULL,
      current_stage TEXT NOT NULL,
      events_json TEXT NOT NULL,
      sandbox_telemetry_json TEXT NOT NULL,
      started_at TEXT NOT NULL,
      completed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS waf_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id TEXT NOT NULL,
      source TEXT NOT NULL,
      target TEXT NOT NULL,
      vector TEXT NOT NULL,
      rule TEXT NOT NULL,
      action TEXT NOT NULL,
      status INTEGER NOT NULL,
      reason TEXT NOT NULL,
      timestamp TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  function deserializeProject(row) {
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      filename: row.filename,
      status: row.status,
      files: JSON.parse(row.files_json),
      sanitized: JSON.parse(row.sanitized_json),
      edgeConfig: JSON.parse(row.edge_config_json),
      fortifyConfig: JSON.parse(row.fortify_config_json),
      sandboxConfig: JSON.parse(row.sandbox_config_json),
      verification: JSON.parse(row.verification_json),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      wafEvents: listWafEvents(row.id)
    };
  }

  function upsertProject(project) {
    const stmt = db.prepare(`
      INSERT INTO projects (
        id, name, filename, status, files_json, sanitized_json,
        edge_config_json, fortify_config_json, sandbox_config_json,
        verification_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        name = excluded.name,
        filename = excluded.filename,
        status = excluded.status,
        files_json = excluded.files_json,
        sanitized_json = excluded.sanitized_json,
        edge_config_json = excluded.edge_config_json,
        fortify_config_json = excluded.fortify_config_json,
        sandbox_config_json = excluded.sandbox_config_json,
        verification_json = excluded.verification_json,
        updated_at = excluded.updated_at
    `);
    stmt.run(
      project.id,
      project.name,
      project.filename || 'index.html',
      project.status || 'PENDING',
      JSON.stringify(project.files || []),
      JSON.stringify(project.sanitized || {}),
      JSON.stringify(project.edgeConfig || {}),
      JSON.stringify(project.fortifyConfig || {}),
      JSON.stringify(project.sandboxConfig || {}),
      JSON.stringify(project.verification || {}),
      project.createdAt,
      project.updatedAt
    );
    return getProject(project.id);
  }

  function getProject(id) {
    const row = db.prepare('SELECT * FROM projects WHERE id = ?').get(String(id || ''));
    return deserializeProject(row);
  }

  function listProjects() {
    const rows = db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all();
    return rows.map(deserializeProject);
  }

  function upsertVaultSecret(rec) {
    db.prepare(`
      INSERT INTO vault_secrets (project_id, key_name, ciphertext, masked_preview, source_file, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(project_id, key_name) DO UPDATE SET
        ciphertext = excluded.ciphertext,
        masked_preview = excluded.masked_preview,
        source_file = excluded.source_file,
        updated_at = excluded.updated_at
    `).run(rec.projectId, rec.keyName, rec.ciphertext, rec.maskedPreview, rec.sourceFile || '', rec.updatedAt);
  }

  function getVaultSecret(projectId, keyName) {
    const row = db
      .prepare('SELECT * FROM vault_secrets WHERE project_id = ? AND key_name = ?')
      .get(projectId, keyName);
    if (!row) return null;
    return {
      projectId: row.project_id,
      keyName: row.key_name,
      ciphertext: row.ciphertext,
      maskedPreview: row.masked_preview,
      sourceFile: row.source_file,
      updatedAt: row.updated_at
    };
  }

  function listVaultSecrets(projectId) {
    return db
      .prepare('SELECT * FROM vault_secrets WHERE project_id = ? ORDER BY key_name ASC')
      .all(projectId)
      .map((row) => ({
        projectId: row.project_id,
        keyName: row.key_name,
        maskedPreview: row.masked_preview,
        sourceFile: row.source_file,
        updatedAt: row.updated_at
      }));
  }

  function upsertAgentRun(run) {
    db.prepare(`
      INSERT INTO agent_runs (id, project_id, status, current_stage, events_json, sandbox_telemetry_json, started_at, completed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        status = excluded.status,
        current_stage = excluded.current_stage,
        events_json = excluded.events_json,
        sandbox_telemetry_json = excluded.sandbox_telemetry_json,
        completed_at = excluded.completed_at
    `).run(
      run.id,
      run.projectId,
      run.status,
      run.currentStage,
      JSON.stringify(run.events || []),
      JSON.stringify(run.sandboxTelemetry || {}),
      run.startedAt,
      run.completedAt || null
    );
  }

  function getAgentRun(runId) {
    const row = db.prepare('SELECT * FROM agent_runs WHERE id = ?').get(String(runId || ''));
    if (!row) return null;
    return {
      id: row.id,
      projectId: row.project_id,
      status: row.status,
      currentStage: row.current_stage,
      events: JSON.parse(row.events_json),
      sandboxTelemetry: JSON.parse(row.sandbox_telemetry_json),
      startedAt: row.started_at,
      completedAt: row.completed_at
    };
  }

  function listRunsForProject(projectId) {
    return db
      .prepare('SELECT * FROM agent_runs WHERE project_id = ? ORDER BY started_at DESC LIMIT 20')
      .all(String(projectId || ''))
      .map((row) => ({
        id: row.id,
        projectId: row.project_id,
        status: row.status,
        currentStage: row.current_stage,
        events: JSON.parse(row.events_json),
        sandboxTelemetry: JSON.parse(row.sandbox_telemetry_json),
        startedAt: row.started_at,
        completedAt: row.completed_at
      }));
  }

  function recordWafEvent(projectId, event) {
    const ts = event.timestamp || new Date().toISOString();
    db.prepare(`
      INSERT INTO waf_events (project_id, source, target, vector, rule, action, status, reason, timestamp)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(projectId),
      String(event.source || 'EDGE'),
      String(event.target || '/'),
      String(event.vector || '').slice(0, 240),
      String(event.rule || 'WAF-PASS-00'),
      String(event.action || 'PASS'),
      Number(event.status) || 200,
      String(event.reason || ''),
      ts
    );
    // Keep most recent 100 events per project
    db.prepare(`
      DELETE FROM waf_events WHERE project_id = ? AND id NOT IN (
        SELECT id FROM waf_events WHERE project_id = ? ORDER BY id DESC LIMIT 100
      )
    `).run(String(projectId), String(projectId));
  }

  function listWafEvents(projectId) {
    return db
      .prepare('SELECT source, target, vector, rule, action, status, reason, timestamp FROM waf_events WHERE project_id = ? ORDER BY id DESC LIMIT 50')
      .all(String(projectId || ''));
  }

  function setSetting(key, value) {
    db.prepare(`
      INSERT INTO settings (key, value_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET
        value_json = excluded.value_json,
        updated_at = excluded.updated_at
    `).run(String(key), JSON.stringify(value), new Date().toISOString());
  }

  function getSetting(key, fallback = null) {
    const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get(String(key));
    if (!row) return fallback;
    try {
      return JSON.parse(row.value_json);
    } catch {
      return fallback;
    }
  }

  return {
    dbPath,
    upsertProject,
    getProject,
    listProjects,
    upsertVaultSecret,
    getVaultSecret,
    listVaultSecrets,
    upsertAgentRun,
    getAgentRun,
    listRunsForProject,
    recordWafEvent,
    listWafEvents,
    setSetting,
    getSetting,
    close() {
      db.close();
    }
  };
}

module.exports = { createDatabase };
