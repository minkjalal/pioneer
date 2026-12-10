'use strict';

function safeDecodeRepeated(str, decodePlus = false) {
  let current = String(str || '');
  for (let i = 0; i < 3; i++) {
    try {
      const source = decodePlus ? current.replace(/\+/g, ' ') : current;
      const next = decodeURIComponent(source);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

const WAF_RULES = [
  {
    id: 'WAF-SQLI-01',
    reason: 'SQL injection signature detected',
    normalizeComments: true,
    pattern:
      /(?:'\s*or\s+(?:\d+\s*=\s*\d+|'[^'\r\n]{0,32}'\s*=\s*'[^'\r\n]{0,32}'?|true)|"\s*or\s+(?:\d+\s*=\s*\d+|"[^"\r\n]{0,32}"\s*=\s*"[^"\r\n]{0,32}"?|true)|\b(?:\d+|true)\s+or\s+\d+\s*=\s*\d+|\bunion\s+(?:all\s+)?select\b|;\s*(?:drop\s+table|waitfor\s+delay)\b|--\s*(?:$|\r|\n)|\b(?:sleep|pg_sleep|benchmark)\(\s*\d+)/i
  },
  {
    id: 'WAF-XSS-01',
    reason: 'Cross-site scripting payload detected',
    pattern:
      /(?:<\s*script\b|(?:^|[\s/"'<])on(?:error|load|click|mouseover|focus|blur|submit|change|mouseenter|toggle)\s*=|javascript\s*:|<\s*iframe\b|<\s*svg\b[^>]*\bon\w+\s*=)/i
  },
  {
    id: 'WAF-TRAVERSAL-01',
    reason: 'Path traversal sequence detected',
    pattern: /(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|\/|\\)|\/etc\/passwd|c:\\windows)/i
  },
  {
    id: 'WAF-CMDI-01',
    reason: 'OS command injection sequence detected',
    pattern: /(?:;\s*(?:cat|ls|id|whoami|curl|wget|powershell|cmd|sh|bash)\b|\$\([^)]+\)|`[^`]+`)/i
  }
];

const BLOCKED_BOT_AGENTS = /(?:sqlmap|nikto|masscan|nmap|dirbuster|wpscan|acunetix|nuclei|gobuster|ffuf)/i;

function inspectWaf({ url = '', payload = '', userAgent = '' } = {}) {
  const rawUrl = String(url);
  const rawPayload = String(payload);
  const decodedUrl = safeDecodeRepeated(rawUrl, true);
  const decodedPayload = safeDecodeRepeated(rawPayload, false);
  const combined = `${rawUrl}\n${decodedUrl}\n${rawPayload}\n${decodedPayload}`;
  const commentCollapsed = combined.replace(/\/\*[\s\S]*?\*\//g, ' ');
  const ua = String(userAgent || '');

  if (BLOCKED_BOT_AGENTS.test(ua)) {
    return {
      allowed: false,
      status: 403,
      action: 'BLOCKED',
      banner: 'APP // MALICIOUS — BLOCKED',
      rule: 'WAF-BOT-01',
      reason: 'Automated attack scanner user-agent blocked at Layer-7',
      layer: 'LAYER-7 WAF'
    };
  }

  for (const rule of WAF_RULES) {
    const target = rule.normalizeComments ? `${combined}\n${commentCollapsed}` : combined;
    if (rule.pattern.test(target)) {
      return {
        allowed: false,
        status: 403,
        action: 'BLOCKED',
        banner: 'APP // MALICIOUS — BLOCKED',
        rule: rule.id,
        reason: rule.reason,
        layer: 'LAYER-7 WAF'
      };
    }
  }

  return {
    allowed: true,
    status: 200,
    action: 'PASS',
    banner: 'VISITOR // VERIFIED',
    rule: 'WAF-PASS-00',
    reason: 'Clean payload passed edge inspection',
    layer: 'LAYER-7 WAF'
  };
}

function createRateLimiter({ maxRequests = 120, windowMs = 60000 } = {}) {
  const buckets = new Map();
  return {
    check(key, nowMs = Date.now()) {
      const k = String(key || 'anonymous');
      const cutoff = nowMs - windowMs;
      let timestamps = buckets.get(k);
      if (!timestamps) {
        timestamps = [];
        buckets.set(k, timestamps);
      }
      while (timestamps.length > 0 && timestamps[0] <= cutoff) {
        timestamps.shift();
      }
      if (timestamps.length >= maxRequests) {
        const retryAfterSec = Math.max(1, Math.ceil((timestamps[0] + windowMs - nowMs) / 1000));
        return { allowed: false, remaining: 0, limit: maxRequests, retryAfterSec };
      }
      timestamps.push(nowMs);
      if (buckets.size > 5000) {
        const oldestKey = buckets.keys().next().value;
        buckets.delete(oldestKey);
      }
      return { allowed: true, remaining: maxRequests - timestamps.length, limit: maxRequests, retryAfterSec: 0 };
    }
  };
}

module.exports = {
  WAF_RULES,
  inspectWaf,
  createRateLimiter
};
