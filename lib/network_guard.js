import net from 'node:net';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { AsyncLocalStorage } from 'node:async_hooks';
import { checkScopeGate, isAddressExcluded, isHostAllowedInScope } from './scope_gate.js';
import { isPrivateOrBlockedHost, validateExternalUrl } from './ssrf_guard.js';
import { envInt } from './config.js';

const policyStore = new AsyncLocalStorage();
let installed = false;

function refuse(policy, kind, target, reason) {
  policy.onBlocked?.({ kind, target, reason });
  return Object.assign(new Error(reason), { code: `SCOPE_GATE_${kind.toUpperCase()}_BLOCKED` });
}

function checkName(hostname, policy) {
  const host = String(hostname ?? '');
  if (net.isIP(host)) return null;
  const { allowed, reason } = isHostAllowedInScope(host, policy.scopeDoc);
  if (!allowed) return refuse(policy, 'dns', host, reason);
  return isPrivateOrBlockedHost(host, policy) ? refuse(policy, 'dns', host, `DNS blocked for private/loopback host ${host}`) : null;
}

function checkAddresses(hostname, addresses, policy) {
  if (net.isIP(String(hostname))) return null;
  const address = addresses.find((ip) => isPrivateOrBlockedHost(ip, policy) || isAddressExcluded(ip, policy.scopeDoc));
  return address ? refuse(policy, 'dns', hostname, `DNS resolved ${hostname} to blocked address ${address}`) : null;
}

function checkSocket({ path, host = '127.0.0.1', port }, policy) {
  if (path) return refuse(policy, 'socket', String(path), `Unix socket egress blocked by network guard (${path})`);
  const name = String(host).replace(/^\[|\]$/g, '');
  const target = `${name}:${port}`;
  if (isPrivateOrBlockedHost(name, policy)) return refuse(policy, 'socket', target, `Socket blocked for private/loopback host ${target}`);
  const gate = checkScopeGate(`${Number(port) === 80 ? 'http' : 'https'}://${net.isIPv6(name) ? `[${name}]` : name}:${port}/`, policy.scopeDoc);
  return gate.allowed ? null : refuse(policy, 'socket', target, gate.reason);
}

function socketOptions([first, second]) {
  const args = Array.isArray(first) ? first : [first, second];
  if (args[0] !== null && typeof args[0] === 'object') return args[0];
  if (/^\d+$/.test(String(args[0]))) return { port: args[0], host: typeof args[1] === 'string' ? args[1] : undefined };
  return { path: args[0] };
}

function installNetworkGuardHooks() {
  if (installed) return;
  installed = true;

  const originalConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function guardedConnect(...args) {
    const policy = policyStore.getStore();
    const refusal = policy && checkSocket(socketOptions(args), policy);
    if (!refusal) return originalConnect.apply(this, args);
    process.nextTick(() => this.destroy(refusal));
    return this;
  };

  const originalLookup = dns.lookup;
  dns.lookup = function guardedLookup(hostname, options, callback) {
    const policy = policyStore.getStore();
    if (!policy) return originalLookup.apply(dns, arguments);
    const done = callback ?? options;
    const refusal = checkName(hostname, policy);
    if (refusal) return process.nextTick(done, refusal);
    return originalLookup(hostname, callback ? options : {}, (err, address, family) => {
      const found = err ? [] : [address].flat().map((entry) => entry.address ?? entry);
      done(err || checkAddresses(hostname, found, policy), address, family);
    });
  };

  const originalPromisesLookup = dnsPromises.lookup;
  dnsPromises.lookup = async function guardedPromisesLookup(hostname, options) {
    const policy = policyStore.getStore();
    const refusal = policy && checkName(hostname, policy);
    if (refusal) throw refusal;
    const result = await originalPromisesLookup(hostname, options);
    const blocked = policy && checkAddresses(hostname, [result].flat().map((entry) => entry.address), policy);
    if (blocked) throw blocked;
    return result;
  };

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async function guardedFetch(input, init = {}) {
    const policy = policyStore.getStore();
    if (!policy) return originalFetch(input, init);

    const first = new Request(input, { ...init, redirect: 'manual' });
    let { url } = first;
    for (let hop = 0; hop <= 5; hop += 1) {
      const gate = checkScopeGate(url, policy.scopeDoc);
      const address = validateExternalUrl(url, policy);
      if (!gate.allowed || !address.valid) throw refuse(policy, 'fetch', url, gate.reason || address.reason);

      const host = URL.canParse(url) ? new URL(url).hostname : '';
      const wait = reserveRequestSlot(host, policy.minIntervalMs);
      if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
      const response = await originalFetch(hop === 0 ? first : new Request(url, { headers: first.headers, signal: first.signal, redirect: 'manual' }));
      const location = response.headers.get('location');
      if (init.redirect === 'manual' || response.status < 300 || response.status >= 400 || !location) return response;
      if (init.redirect === 'error' || !URL.canParse(location, url)) throw refuse(policy, 'redirect', location, `Redirect to ${location} is not allowed`);
      url = new URL(location, url).href;
    }
    throw refuse(policy, 'redirect', url, 'Exceeded maximum scoped redirect hops');
  };
}

// Per-host outbound pacing and request accounting, shared across the sequential
// checks of a scan. reserveRequestSlot runs to its return with no await, so
// concurrent callers each claim a distinct slot and cannot burst past the interval.
const nextSlotAt = new Map();
let totalRequests = 0;
const requestsByHost = new Map();

export function reserveRequestSlot(host, minIntervalMs, now = Date.now()) {
  totalRequests += 1;
  requestsByHost.set(host, (requestsByHost.get(host) ?? 0) + 1);
  if (!(minIntervalMs > 0)) return 0;
  const earliest = Math.max(now, nextSlotAt.get(host) ?? 0);
  nextSlotAt.set(host, earliest + minIntervalMs);
  return earliest - now;
}

export function networkGuardStats() {
  return { total: totalRequests, byHost: Object.fromEntries(requestsByHost) };
}

export function resetNetworkGuardStats() {
  totalRequests = 0;
  requestsByHost.clear();
  nextSlotAt.clear();
}

export function withScopedNetworkPolicy({ scopeDoc, allowLoopback = false, onBlocked, minIntervalMs }, fn) {
  installNetworkGuardHooks();
  const interval = minIntervalMs ?? envInt('ISHASTRA_SCAN_MIN_INTERVAL_MS', 0, 0, 60000);
  return policyStore.run({ scopeDoc, allowLoopback, onBlocked, minIntervalMs: interval }, fn);
}
