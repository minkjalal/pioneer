'use strict';

const crypto = require('node:crypto');

/**
 * AES-256-GCM encrypted per-project secret vault.
 * Derives a 256-bit key via SHA-256 from PIONEER_VAULT_KEY (or fallback secret).
 */
function createSecretVault({ masterKey = process.env.PIONEER_VAULT_KEY || process.env.PIONEER_SECRET, db = null } = {}) {
  const keyMaterial =
    typeof masterKey === 'string' && masterKey.length >= 16
      ? masterKey
      : crypto.randomBytes(32).toString('hex');
  const aesKey = crypto.createHash('sha256').update(keyMaterial, 'utf8').digest();
  const memoryStore = new Map();

  function encryptValue(plaintext) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
    const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('base64')}.${tag.toString('base64')}.${encrypted.toString('base64')}`;
  }

  function decryptValue(envelope) {
    const parts = String(envelope || '').split('.');
    if (parts.length !== 3) {
      throw new Error('Corrupt vault envelope');
    }
    const [ivB64, tagB64, dataB64] = parts;
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, Buffer.from(ivB64, 'base64'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataB64, 'base64')),
      decipher.final()
    ]);
    return decrypted.toString('utf8');
  }

  function maskValue(plaintext) {
    const str = String(plaintext || '');
    if (str.length <= 8) return '••••••••';
    return `${str.slice(0, 4)}••••${str.slice(-4)}`;
  }

  function setSecret(projectId, keyName, plaintextValue, sourceFile = '') {
    const normProject = String(projectId || 'default');
    const normKey = String(keyName || '').trim().toUpperCase();
    if (!normKey) throw new Error('Vault key name is required');
    const ciphertext = encryptValue(plaintextValue);
    const now = new Date().toISOString();
    const record = {
      projectId: normProject,
      keyName: normKey,
      ciphertext,
      maskedPreview: maskValue(plaintextValue),
      sourceFile,
      updatedAt: now
    };
    if (db && typeof db.upsertVaultSecret === 'function') {
      db.upsertVaultSecret(record);
    } else {
      if (!memoryStore.has(normProject)) memoryStore.set(normProject, new Map());
      memoryStore.get(normProject).set(normKey, record);
    }
    return {
      keyName: normKey,
      maskedPreview: record.maskedPreview,
      sourceFile,
      updatedAt: now
    };
  }

  function getSecret(projectId, keyName) {
    const normProject = String(projectId || 'default');
    const normKey = String(keyName || '').trim().toUpperCase();
    const rec =
      db && typeof db.getVaultSecret === 'function'
        ? db.getVaultSecret(normProject, normKey)
        : memoryStore.get(normProject) && memoryStore.get(normProject).get(normKey);
    if (!rec) return null;
    return decryptValue(rec.ciphertext);
  }

  function listSecretMetadata(projectId) {
    const normProject = String(projectId || 'default');
    if (db && typeof db.listVaultSecrets === 'function') {
      return db.listVaultSecrets(normProject).map((r) => ({
        keyName: r.keyName,
        maskedPreview: r.maskedPreview,
        sourceFile: r.sourceFile,
        encrypted: true,
        algorithm: 'AES-256-GCM',
        updatedAt: r.updatedAt
      }));
    }
    const map = memoryStore.get(normProject);
    if (!map) return [];
    return Array.from(map.values()).map((r) => ({
      keyName: r.keyName,
      maskedPreview: r.maskedPreview,
      sourceFile: r.sourceFile,
      encrypted: true,
      algorithm: 'AES-256-GCM',
      updatedAt: r.updatedAt
    }));
  }

  return {
    encryptValue,
    decryptValue,
    setSecret,
    getSecret,
    listSecretMetadata
  };
}

module.exports = { createSecretVault };
