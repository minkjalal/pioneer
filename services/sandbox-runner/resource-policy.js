'use strict';

const os = require('node:os');

const LOCAL_LIMITS = Object.freeze({
  minRamGb: Number(process.env.SANDBOX_MIN_RAM_GB) || 2,
  maxRamGb: Number(process.env.SANDBOX_MAX_RAM_GB) || 4,
  minCpus: Number(process.env.SANDBOX_MIN_CPUS) || 2,
  maxCpus: Number(process.env.SANDBOX_MAX_CPUS) || 4,
  defaultRamGb: Number(process.env.SANDBOX_DEFAULT_RAM_GB) || 2,
  defaultCpus: Number(process.env.SANDBOX_DEFAULT_CPUS) || 2,
  ttlMs: Number(process.env.SANDBOX_TTL_MS) || 180000
});

const VPS_CEILING = Object.freeze({
  maxRamGb: Number(process.env.VPS_MAX_RAM_GB) || 32,
  maxCpus: Number(process.env.VPS_MAX_CPUS) || 16
});

function getResourcePolicy(vpsConfig = {}) {
  const vpsConnected = Boolean(vpsConfig.connected || process.env.VPS_CONNECTED === 'true');
  const hostRamGb = Math.max(2, Math.floor(os.totalmem() / (1024 * 1024 * 1024)));
  const hostCpus = Math.max(2, os.cpus().length);

  const maxRamGb = vpsConnected
    ? Math.max(LOCAL_LIMITS.maxRamGb, Math.min(VPS_CEILING.maxRamGb, Number(vpsConfig.maxRamGb) || VPS_CEILING.maxRamGb))
    : LOCAL_LIMITS.maxRamGb;

  const maxCpus = vpsConnected
    ? Math.max(LOCAL_LIMITS.maxCpus, Math.min(VPS_CEILING.maxCpus, Number(vpsConfig.maxCpus) || VPS_CEILING.maxCpus))
    : LOCAL_LIMITS.maxCpus;

  const ramOptionsGb = [];
  for (let r = LOCAL_LIMITS.minRamGb; r <= maxRamGb; r += r < 4 ? 1 : r < 8 ? 2 : 4) {
    if (!ramOptionsGb.includes(r)) ramOptionsGb.push(r);
  }
  if (!ramOptionsGb.includes(4) && maxRamGb >= 4) ramOptionsGb.push(4);
  ramOptionsGb.sort((a, b) => a - b);

  const cpuOptions = [];
  for (let c = LOCAL_LIMITS.minCpus; c <= maxCpus; c += c < 4 ? 1 : 2) {
    if (!cpuOptions.includes(c)) cpuOptions.push(c);
  }
  if (!cpuOptions.includes(4) && maxCpus >= 4) cpuOptions.push(4);
  cpuOptions.sort((a, b) => a - b);

  return {
    mode: vpsConnected ? 'vps-scaled' : 'local-capped',
    vpsConnected,
    vpsDomain: vpsConfig.domain || process.env.VPS_DOMAIN || '',
    vpsEndpointUrl: vpsConfig.endpointUrl || process.env.VPS_ENDPOINT_URL || '',
    minRamGb: LOCAL_LIMITS.minRamGb,
    maxRamGb,
    minCpus: LOCAL_LIMITS.minCpus,
    maxCpus,
    defaultRamGb: LOCAL_LIMITS.defaultRamGb,
    defaultCpus: LOCAL_LIMITS.defaultCpus,
    ramOptionsGb,
    cpuOptions,
    hostDetected: {
      totalRamGb: hostRamGb,
      cpuCores: hostCpus,
      platform: os.platform(),
      arch: os.arch()
    }
  };
}

function validateSandboxSpecs(requested = {}, vpsConfig = {}) {
  const policy = getResourcePolicy(vpsConfig);
  const ramGb =
    requested.ramGb === undefined || requested.ramGb === null
      ? policy.defaultRamGb
      : Number(requested.ramGb);
  const cpus =
    requested.cpus === undefined || requested.cpus === null
      ? policy.defaultCpus
      : Number(requested.cpus);

  if (!Number.isFinite(ramGb) || ramGb < policy.minRamGb || ramGb > policy.maxRamGb) {
    throw new RangeError(
      `RAM cap must be between ${policy.minRamGb} GB and ${policy.maxRamGb} GB in ${policy.mode} mode (received ${requested.ramGb})`
    );
  }
  if (!Number.isFinite(cpus) || cpus < policy.minCpus || cpus > policy.maxCpus) {
    throw new RangeError(
      `CPU cap must be between ${policy.minCpus} and ${policy.maxCpus} vCPUs in ${policy.mode} mode (received ${requested.cpus})`
    );
  }

  return {
    ramGb: Number(ramGb),
    ramMb: Math.round(Number(ramGb) * 1024),
    cpus: Number(cpus),
    ttlMs: LOCAL_LIMITS.ttlMs,
    policyMode: policy.mode,
    vpsConnected: policy.vpsConnected
  };
}

module.exports = {
  LOCAL_LIMITS,
  VPS_CEILING,
  getResourcePolicy,
  validateSandboxSpecs
};
