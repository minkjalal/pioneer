'use strict';

const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Access-Control-Allow-Origin': 'null',
  'Vary': 'Origin'
});

const PREVIEW_SHELL_HEADERS = Object.freeze({
  ...SECURITY_HEADERS,
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'",
  'X-Frame-Options': 'SAMEORIGIN'
});

const DEPLOYED_SITE_HEADERS = Object.freeze({
  ...SECURITY_HEADERS,
  'Content-Security-Policy':
    "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'none'",
  'X-Frame-Options': 'SAMEORIGIN'
});

function buildSiteSecurityHeaders(site, baseHeaders = SECURITY_HEADERS) {
  const headers = { ...baseHeaders };
  const fortify = (site && site.fortifyConfig) || {};
  if (fortify.hstsPreload === false) {
    delete headers['Strict-Transport-Security'];
  }
  if (fortify.strictCsp === false) {
    headers['Content-Security-Policy'] =
      "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'";
  }
  if (fortify.corsPolicy === 'same-origin') {
    headers['Access-Control-Allow-Origin'] = 'same-origin';
  }
  return headers;
}

module.exports = {
  SECURITY_HEADERS,
  PREVIEW_SHELL_HEADERS,
  DEPLOYED_SITE_HEADERS,
  buildSiteSecurityHeaders
};
