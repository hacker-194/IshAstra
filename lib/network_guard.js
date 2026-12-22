import net from 'node:net';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { AsyncLocalStorage } from 'node:async_hooks';
import { checkScopeGate, isHostAllowedInScope, isLoopbackHost } from './scope_gate.js';
import { isPrivateOrBlockedHost, validateExternalUrl } from './ssrf_guard.js';

const HOOK_KEY = Symbol.for('ishastra.networkGuardInstalled');
const policyStore = new AsyncLocalStorage();
let globalPolicy = null;

function createScopeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function normalizeHost(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function getAllowedPorts(scopeDoc) {
  return Array.isArray(scopeDoc?.allowed_ports) ? scopeDoc.allowed_ports.map(Number) : [80, 443];
}

function recordPolicyBlock(policy, event) {
  if (Array.isArray(policy.blockedEvents)) {
    policy.blockedEvents.push(event);
  }
  if (typeof policy.onBlocked === 'function') {
    try {
      policy.onBlocked(event);
    } catch {
      // ignore telemetry failure
    }
  }
}

function getActivePolicy() {
  return policyStore.getStore() || globalPolicy;
}

function evaluateDnsTarget(hostname, policy) {
  const cleanHost = normalizeHost(hostname);
  if (!cleanHost) {
    return { allowed: false, reason: 'Empty hostname in DNS lookup' };
  }
  if (Array.isArray(policy.allowHosts) && policy.allowHosts.map(normalizeHost).includes(cleanHost)) {
    return { allowed: true };
  }
  if (policy.allowLoopbackProxyPorts?.length && isLoopbackHost(cleanHost)) {
    return { allowed: true, loopbackOnlyForProxy: true };
  }
  const hostCheck = isHostAllowedInScope(cleanHost, policy.scopeDoc);
  if (!hostCheck.allowed) {
    return { allowed: false, reason: hostCheck.reason };
  }
  if (isPrivateOrBlockedHost(cleanHost, { allowLoopback: Boolean(policy.allowLoopback) })) {
    return { allowed: false, reason: `DNS blocked for private/loopback host ${cleanHost}` };
  }
  return { allowed: true };
}

function evaluateSocketTarget(hostRaw, portNum, policy) {
  const host = normalizeHost(hostRaw || 'localhost');
  const port = Number(portNum);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, reason: `Invalid socket port: ${portNum}` };
  }
  if (policy.allowLoopbackProxyPorts?.includes(port) && isLoopbackHost(host)) {
    return { allowed: true };
  }
  if (Array.isArray(policy.allowHosts) && policy.allowHosts.map(normalizeHost).includes(host)) {
    return { allowed: true };
  }

  const allowLoopback = Boolean(policy.allowLoopback);
  if (isPrivateOrBlockedHost(host, { allowLoopback })) {
    return { allowed: false, reason: `Socket blocked for private/loopback host ${host}:${port}` };
  }

  const allowedPorts = getAllowedPorts(policy.scopeDoc);
  if (allowedPorts.length > 0 && !allowedPorts.includes(port)) {
    return { allowed: false, reason: `Port ${port} is outside allowed_ports (${allowedPorts.join(', ')})` };
  }

  const protocol = port === 80 ? 'http:' : 'https:';
  const formattedHost = net.isIPv6(host) ? `[${host}]` : host;
  const gate = checkScopeGate(`${protocol}//${formattedHost}:${port}/`, policy.scopeDoc);
  if (gate.allowed) {
    return { allowed: true };
  }

  // Allow socket connection to an IP only if dns.lookup already validated it for an in-scope hostname
  if (net.isIP(host) && policy.verifiedIps instanceof Set && policy.verifiedIps.has(host)) {
    const expiryCheck = policy.scopeDoc?.expires_at ? Date.parse(String(policy.scopeDoc.expires_at)) : null;
    if (expiryCheck !== null && (!Number.isFinite(expiryCheck) || expiryCheck <= Date.now())) {
      return { allowed: false, reason: `Authorized scope expired at ${policy.scopeDoc.expires_at}` };
    }
    return { allowed: true };
  }

  return { allowed: false, reason: gate.reason };
}

function normalizeSocketConnectArgs(args) {
  let options = {};
  if (Array.isArray(args[0])) {
    options = args[0][0] || {};
  } else if (typeof args[0] === 'object' && args[0] !== null) {
    options = args[0];
  } else if (typeof args[0] === 'number' || (typeof args[0] === 'string' && /^\d+$/.test(args[0]))) {
    options = { port: Number(args[0]) };
    if (typeof args[1] === 'string') {
      options.host = args[1];
    }
  } else if (typeof args[0] === 'string') {
    options = { path: args[0] };
  }
  return options;
}

export function installNetworkGuardHooks() {
  if (globalThis[HOOK_KEY]) return;
  globalThis[HOOK_KEY] = true;

  const origConnect = net.Socket.prototype.connect;
  const origDnsLookup = dns.lookup;
  const origDnsPromisesLookup = dnsPromises.lookup;
  const origFetch = globalThis.fetch;

  net.Socket.prototype.connect = function guardedConnect(...args) {
    const policy = getActivePolicy();
    if (!policy) {
      return origConnect.apply(this, args);
    }

    const opts = normalizeSocketConnectArgs(args);
    if (opts.path && !policy.allowUnixSockets) {
      const reason = `Unix socket egress blocked by network guard (${opts.path})`;
      recordPolicyBlock(policy, { kind: 'socket', target: String(opts.path), reason });
      const err = createScopeError('SCOPE_GATE_SOCKET_BLOCKED', reason);
      process.nextTick(() => this.destroy(err));
      return this;
    }

    const host = opts.host || '127.0.0.1';
    const port = opts.port;
    const verdict = evaluateSocketTarget(host, port, policy);
    if (!verdict.allowed) {
      const target = `${normalizeHost(host)}:${port}`;
      recordPolicyBlock(policy, { kind: 'socket', target, reason: verdict.reason });
      const err = createScopeError('SCOPE_GATE_SOCKET_BLOCKED', verdict.reason);
      process.nextTick(() => this.destroy(err));
      return this;
    }

    return origConnect.apply(this, args);
  };

  dns.lookup = function guardedDnsLookup(hostname, optionsOrCb, maybeCb) {
    const policy = getActivePolicy();
    if (!policy) {
      return origDnsLookup.apply(this, arguments);
    }

    let options = typeof optionsOrCb === 'function' ? {} : (optionsOrCb || {});
    const cb = typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb;
    if (typeof options === 'number') options = { family: options };

    const check = evaluateDnsTarget(hostname, policy);
    if (!check.allowed) {
      recordPolicyBlock(policy, { kind: 'dns', target: String(hostname || ''), reason: check.reason });
      const err = createScopeError('SCOPE_GATE_DNS_BLOCKED', check.reason);
      if (typeof cb === 'function') {
        process.nextTick(() => cb(err));
        return;
      }
      throw err;
    }

    return origDnsLookup.call(dns, hostname, options, (err, address, family) => {
      if (err) return cb(err);
      const list = Array.isArray(address) ? address : [{ address, family }];
      for (const item of list) {
        const allowLoopback = Boolean(policy.allowLoopback || check.loopbackOnlyForProxy);
        if (isPrivateOrBlockedHost(item.address, { allowLoopback })) {
          const reason = `DNS resolved ${hostname} to blocked address ${item.address}`;
          recordPolicyBlock(policy, { kind: 'dns', target: String(hostname || ''), reason });
          return cb(createScopeError('SCOPE_GATE_DNS_BLOCKED', reason));
        }
        if (policy.verifiedIps instanceof Set && !check.loopbackOnlyForProxy) {
          policy.verifiedIps.add(normalizeHost(item.address));
        }
      }
      return cb(null, address, family);
    });
  };

  dnsPromises.lookup = async function guardedDnsPromisesLookup(hostname, options) {
    const policy = getActivePolicy();
    if (!policy) {
      return origDnsPromisesLookup.call(dnsPromises, hostname, options);
    }

    const check = evaluateDnsTarget(hostname, policy);
    if (!check.allowed) {
      recordPolicyBlock(policy, { kind: 'dns', target: String(hostname || ''), reason: check.reason });
      throw createScopeError('SCOPE_GATE_DNS_BLOCKED', check.reason);
    }

    const result = await origDnsPromisesLookup.call(dnsPromises, hostname, options);
    const list = Array.isArray(result) ? result : [result];
    for (const item of list) {
      const allowLoopback = Boolean(policy.allowLoopback || check.loopbackOnlyForProxy);
      if (isPrivateOrBlockedHost(item.address, { allowLoopback })) {
        const reason = `DNS resolved ${hostname} to blocked address ${item.address}`;
        recordPolicyBlock(policy, { kind: 'dns', target: String(hostname || ''), reason });
        throw createScopeError('SCOPE_GATE_DNS_BLOCKED', reason);
      }
      if (policy.verifiedIps instanceof Set && !check.loopbackOnlyForProxy) {
        policy.verifiedIps.add(normalizeHost(item.address));
      }
    }
    return result;
  };

  globalThis.fetch = async function guardedFetch(input, init = {}) {
    const policy = getActivePolicy();
    if (!policy) {
      return origFetch(input, init);
    }

    let currentUrl = typeof input === 'string'
      ? input
      : (input instanceof URL ? input.toString() : input?.url);
    const allowLoopback = Boolean(policy.allowLoopback);
    const maxRedirects = init?.redirect === 'manual' ? 0 : 5;

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      const gate = checkScopeGate(currentUrl, policy.scopeDoc);
      const ext = validateExternalUrl(currentUrl, { allowLoopback });
      if (!gate.allowed || !ext.valid) {
        const reason = !gate.allowed ? gate.reason : ext.reason;
        recordPolicyBlock(policy, { kind: 'fetch', target: String(currentUrl || ''), reason });
        throw createScopeError('SCOPE_GATE_FETCH_BLOCKED', reason);
      }

      const nextInit = { ...init, redirect: 'manual' };
      const reqInput = hop === 0 && input instanceof Request ? new Request(currentUrl, nextInit) : currentUrl;
      const response = await origFetch(reqInput, hop === 0 && input instanceof Request ? undefined : nextInit);

      if (init?.redirect === 'manual' || response.status < 300 || response.status >= 400) {
        return response;
      }

      const loc = response.headers.get('location');
      if (!loc) return response;
      try {
        currentUrl = new URL(loc, currentUrl).toString();
      } catch {
        const reason = `Invalid redirect URL in fetch response: ${loc}`;
        recordPolicyBlock(policy, { kind: 'redirect', target: loc, reason });
        throw createScopeError('SCOPE_GATE_REDIRECT_BLOCKED', reason);
      }

      if (init?.redirect === 'error') {
        const reason = `Fetch configured with redirect=error blocked redirect to ${currentUrl}`;
        recordPolicyBlock(policy, { kind: 'redirect', target: currentUrl, reason });
        throw createScopeError('SCOPE_GATE_REDIRECT_BLOCKED', reason);
      }
    }

    throw createScopeError('SCOPE_GATE_REDIRECT_BLOCKED', 'Exceeded maximum scoped redirect hops');
  };
}

export function createNetworkPolicy(opts = {}) {
  return {
    scopeDoc: opts.scopeDoc || null,
    allowLoopback: Boolean(opts.allowLoopback),
    allowHosts: Array.isArray(opts.allowHosts) ? opts.allowHosts : [],
    allowLoopbackProxyPorts: Array.isArray(opts.allowLoopbackProxyPorts) ? opts.allowLoopbackProxyPorts.map(Number) : [],
    allowUnixSockets: Boolean(opts.allowUnixSockets),
    onBlocked: typeof opts.onBlocked === 'function' ? opts.onBlocked : null,
    verifiedIps: new Set(),
    blockedEvents: [],
  };
}

export function setGlobalScopedNetworkPolicy(opts = null) {
  installNetworkGuardHooks();
  globalPolicy = opts ? createNetworkPolicy(opts) : null;
  return globalPolicy;
}

export async function withScopedNetworkPolicy(opts, fn) {
  installNetworkGuardHooks();
  const policy = createNetworkPolicy(opts);
  return policyStore.run(policy, () => fn(policy));
}
