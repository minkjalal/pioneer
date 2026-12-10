'use strict';

const crypto = require('node:crypto');

function createDefaultSecret(envSecret = process.env.PIONEER_SECRET) {
  return typeof envSecret === 'string' && envSecret.length >= 16
    ? envSecret
    : crypto.randomBytes(32).toString('hex');
}

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function signHmac(encodedInput, secret) {
  return base64UrlEncode(crypto.createHmac('sha256', secret).update(encodedInput).digest());
}

/**
 * Issues a signed JWT-compatible HS256 edge token binding ageVerified, consent, and siteId.
 */
function issueToken(
  { ageVerified = false, consent = false, ttlSeconds = 3600, siteId = null, minimumAge = 18 } = {},
  secret
) {
  if (!secret || typeof secret !== 'string') {
    throw new Error('Signing secret is required');
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const safeTtl = Math.max(1, Math.min(86400, Number(ttlSeconds) || 3600));
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = {
    sub: 'edge-visitor',
    ageVerified: Boolean(ageVerified),
    consent: Boolean(consent),
    minimumAge: Number(minimumAge) || 18,
    iat: nowSec,
    exp: nowSec + safeTtl,
    jti: crypto.randomBytes(8).toString('hex')
  };
  if (siteId && typeof siteId === 'string') {
    payload.siteId = siteId;
  }
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${header}.${encodedPayload}`;
  const sig = signHmac(signingInput, secret);
  return {
    token: `${signingInput}.${sig}`,
    payload
  };
}

function verifyToken(token, secret, nowMs = Date.now()) {
  if (!token || typeof token !== 'string' || !secret) {
    return { valid: false, reason: 'missing_token' };
  }
  const parts = token.split('.');
  // Support 3-part JWT (header.payload.sig) and legacy 2-part (payload.sig)
  let signingInput;
  let encodedPayload;
  let providedSig;
  if (parts.length === 3 && parts[0] && parts[1] && parts[2]) {
    signingInput = `${parts[0]}.${parts[1]}`;
    encodedPayload = parts[1];
    providedSig = parts[2];
  } else if (parts.length === 2 && parts[0] && parts[1]) {
    signingInput = parts[0];
    encodedPayload = parts[0];
    providedSig = parts[1];
  } else {
    return { valid: false, reason: 'malformed_token' };
  }

  const expectedSig = signHmac(signingInput, secret);
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'invalid_signature' };
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(encodedPayload));
  } catch {
    return { valid: false, reason: 'invalid_payload' };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    return { valid: false, reason: 'token_expired' };
  }
  if (payload.ageVerified !== true || payload.consent !== true) {
    return { valid: false, reason: 'insufficient_claims' };
  }
  return { valid: true, payload };
}

function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        result[key] = decodeURIComponent(val);
      } catch {
        result[key] = val;
      }
    }
  }
  return result;
}

function extractEdgeToken(req, cookieName = 'pioneer_site_token') {
  const authHeader = req.headers && req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers && req.headers.cookie);
  return cookies[cookieName] || '';
}

module.exports = {
  createDefaultSecret,
  issueToken,
  verifyToken,
  parseCookies,
  extractEdgeToken
};
