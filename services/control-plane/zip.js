'use strict';

const AdmZip = require('adm-zip');

const MAX_ZIP_ENTRIES = 128;
const MAX_ENTRY_BYTES = 256 * 1024;
const MAX_TOTAL_EXTRACTED_BYTES = 2 * 1024 * 1024;

function classifyExtension(filename) {
  const lower = String(filename || '').toLowerCase();
  if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'html';
  if (
    lower.endsWith('.js') ||
    lower.endsWith('.mjs') ||
    lower.endsWith('.cjs') ||
    lower.endsWith('.jsx') ||
    lower.endsWith('.ts') ||
    lower.endsWith('.tsx')
  ) {
    return 'js';
  }
  if (lower.endsWith('.css')) return 'css';
  return null;
}

function validateSafeEntryPath(rawName) {
  const clean = String(rawName || '').replace(/\\/g, '/');
  if (
    !clean ||
    clean.includes('\0') ||
    clean.includes('..') ||
    clean.startsWith('/') ||
    /^[a-zA-Z]:/.test(clean)
  ) {
    throw new Error(`Unsafe ZIP entry path rejected: ${rawName}`);
  }
  return clean.replace(/^\.\//, '');
}

function extractZipProjectFiles(zipBuffer) {
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length < 22) {
    throw new Error('Invalid ZIP archive: file too small');
  }

  let zip;
  try {
    zip = new AdmZip(zipBuffer);
  } catch (err) {
    throw new Error(`Invalid ZIP archive: ${err.message}`);
  }

  const entries = zip.getEntries();
  if (entries.length > MAX_ZIP_ENTRIES) {
    throw new RangeError(`ZIP contains too many entries (max ${MAX_ZIP_ENTRIES})`);
  }

  const projectFiles = [];
  let totalExtractedBytes = 0;

  for (const entry of entries) {
    const rawName = entry.entryName;
    if (!rawName || entry.isDirectory || rawName.endsWith('/') || rawName.startsWith('__MACOSX/')) {
      continue;
    }

    const safePath = validateSafeEntryPath(rawName);
    const kind = classifyExtension(safePath);
    if (!kind) continue;

    if (entry.header && entry.header.size > MAX_ENTRY_BYTES) {
      throw new RangeError(`ZIP entry "${safePath}" exceeds 256KB limit`);
    }

    const plainBuffer = entry.getData();
    if (plainBuffer.length > MAX_ENTRY_BYTES) {
      throw new RangeError(`ZIP entry "${safePath}" exceeds 256KB limit`);
    }

    totalExtractedBytes += plainBuffer.length;
    if (totalExtractedBytes > MAX_TOTAL_EXTRACTED_BYTES) {
      throw new RangeError('Total extracted ZIP source size exceeds 2MB limit');
    }

    projectFiles.push({
      path: safePath,
      kind,
      bytes: plainBuffer.length,
      content: plainBuffer.toString('utf8')
    });
  }

  if (projectFiles.length === 0) {
    throw new Error('No supported .html, .js, .ts, or .css files found in ZIP archive');
  }

  return projectFiles;
}

function buildPatchedZipBuffer(project, vaultSecrets = [], edgeBundleScript = '') {
  const zip = new AdmZip();
  const perFile = (project.sanitized && project.sanitized.perFile) || [];

  for (const fileResult of perFile) {
    const relPath = validateSafeEntryPath(fileResult.path || 'index.html');
    zip.addFile(relPath, Buffer.from(fileResult.patched || '', 'utf8'));
  }

  if (vaultSecrets.length > 0) {
    const envLines = [
      '# Encrypted secrets were extracted by Project Pioneer AST Engine.',
      '# Populate these keys in your VPS .env or secret manager before running.',
      ...vaultSecrets.map((s) => `${s.keyName}=REPLACE_WITH_SECRET # masked=${s.maskedPreview}`)
    ];
    zip.addFile('.env.vault.example', Buffer.from(envLines.join('\n') + '\n', 'utf8'));
  }

  if (edgeBundleScript) {
    zip.addFile('pioneer-edge-server.js', Buffer.from(edgeBundleScript, 'utf8'));
  }

  const report = {
    projectId: project.id,
    name: project.name,
    status: project.status,
    score: project.sanitized ? project.sanitized.score : null,
    findingsCount: project.sanitized && project.sanitized.findings ? project.sanitized.findings.length : 0,
    findings: project.sanitized ? project.sanitized.findings : [],
    verification: project.verification || null,
    edgeConfig: project.edgeConfig,
    fortifyConfig: project.fortifyConfig,
    exportedAt: new Date().toISOString()
  };
  zip.addFile('pioneer-security-report.json', Buffer.from(JSON.stringify(report, null, 2), 'utf8'));

  return zip.toBuffer();
}

module.exports = {
  classifyExtension,
  extractZipProjectFiles,
  buildPatchedZipBuffer
};
