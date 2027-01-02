import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { lookup } from 'node:dns/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { envInt } from './config.js';
import { checkScopeGate, isAddressExcluded, isLoopbackHost, normalizeCidr } from './scope_gate.js';

const NOT_PUBLIC_RANGES = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '168.63.129.16/32',
  '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/3',
  '::/96', '64:ff9b::/96', '64:ff9b:1::/48', '2001::/32', '2002::/16', 'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
];
const NOT_PUBLIC = new net.BlockList();
for (const range of NOT_PUBLIC_RANGES) {
  const [address, prefix] = range.split('/');
  NOT_PUBLIC.addSubnet(address, Number(prefix), `ipv${net.isIP(address)}`);
}

const ipv4ToInt = (ip) => ip.split('.').reduce((acc, octet) => (acc * 256) + Number(octet), 0) >>> 0;
const v4Range = (cidr) => {
  const [ip, len] = cidr.split('/');
  const size = 2 ** (32 - Number(len));
  const base = Math.floor(ipv4ToInt(ip) / size) * size;
  return [base, base + size - 1];
};
const PRIVATE_V4 = NOT_PUBLIC_RANGES.filter((r) => net.isIPv4(r.split('/')[0])).map(v4Range);

export function cidrOverlapsPrivate(cidr) {
  const c = normalizeCidr(cidr);
  if (!c) return false;
  const [ca, cb] = v4Range(c);
  return PRIVATE_V4.some(([pa, pb]) => ca <= pb && pa <= cb);
}

export function isPrivateOrBlockedHost(hostname, { allowLoopback = false } = {}) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '').split('%')[0];
  if (allowLoopback && isLoopbackHost(h)) return false;
  const family = net.isIP(h);
  if (family) return NOT_PUBLIC.check(h, `ipv${family}`);
  return !h || /^(?:\d+|0x[\da-f]+)$/.test(h) || /(?:^|\.)(?:localhost|local|internal)$/.test(h);
}

export function validateExternalUrl(rawUrl, opts = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return { valid: false, reason: 'Invalid URL format' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { valid: false, reason: 'Only http:// and https:// URLs are permitted' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Embedded URL credentials are not permitted' };
  }
  if (isPrivateOrBlockedHost(parsed.hostname, opts)) {
    return { valid: false, reason: `Blocked loopback/private/link-local destination host: ${parsed.hostname}` };
  }
  return { valid: true, url: parsed.toString(), hostname: parsed.hostname };
}

export function createScanLookup(ask = lookup) {
  const answers = new Map();
  return (hostname, options) => {
    if (!answers.has(hostname)) {
      const answer = ask(hostname, options);
      answers.set(hostname, answer);
      answer.catch(() => answers.delete(hostname));
    }
    return answers.get(hostname);
  };
}

export async function resolvePublicTarget(rawUrl, opts = {}) {
  const urlCheck = validateExternalUrl(rawUrl, opts);
  if (!urlCheck.valid) {
    return { ok: false, blocked: true, reason: urlCheck.reason, url: null, hostname: null, ips: [] };
  }
  const { url } = urlCheck;
  const hostname = urlCheck.hostname.replace(/^\[|\]$/g, '');
  const failed = (blocked, reason) => ({ ok: false, blocked, reason, url, hostname, ips: [] });
  let ips = [hostname];
  if (!net.isIP(hostname)) {
    const find = () => (opts.dnsLookup || lookup)(hostname, { all: true });
    try {
      const records = await find().catch((err) => { if (err.code !== 'EAI_AGAIN') throw err; return find(); });
      ips = records.map((record) => record.address);
    } catch (err) {
      return failed(false, `DNS lookup failed (${err.code || err.message})`);
    }
    if (!ips.length) return failed(false, `DNS lookup returned no addresses for ${hostname}`);
  }
  for (const ip of ips) {
    if (isPrivateOrBlockedHost(ip, opts)) return failed(true, `DNS resolved ${hostname} to blocked IP ${ip}`);
    if (isAddressExcluded(ip, opts.scopeDoc)) return failed(true, `${hostname} has the address ${ip}, which is excluded from the scope`);
  }
  return { ok: true, blocked: false, url, hostname, ips };
}

export const pinnedTo = (ips, timeoutMs) => ({
  autoSelectFamily: true,
  autoSelectFamilyAttemptTimeout: Math.ceil(timeoutMs / 2),
  lookup: (_host, _options, callback) => callback(null, ips.map((address) => ({ address, family: net.isIP(address) }))),
});

export async function validateWebhookDestination(rawUrl, opts = {}) {
  const urlCheck = validateExternalUrl(rawUrl, opts);
  if (!urlCheck.valid) {
    return { ok: false, blocked: true, reason: urlCheck.reason, hostname: null, url: null, ips: [] };
  }
  const allowlistRaw = opts.allowlist ?? process.env.ISHASTRA_WEBHOOK_ALLOWLIST ?? '';
  const allowlist = String(allowlistRaw)
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (allowlist.length > 0) {
    const host = urlCheck.hostname.toLowerCase();
    const matched = allowlist.some((pat) => (pat.startsWith('*.') ? host.endsWith(pat.slice(1)) : host === pat));
    if (!matched) {
      return {
        ok: false,
        blocked: true,
        reason: `Webhook destination host ${host} is outside ISHASTRA_WEBHOOK_ALLOWLIST`,
        hostname: urlCheck.hostname,
        url: urlCheck.url,
        ips: [],
      };
    }
  }
  const resolved = await resolvePublicTarget(urlCheck.url, opts);
  if (!resolved.ok && resolved.blocked) {
    return resolved;
  }
  return {
    ok: true,
    blocked: false,
    url: urlCheck.url,
    hostname: urlCheck.hostname,
    ips: resolved.ips || [],
    dns_resolved: Boolean(resolved.ok),
    note: resolved.ok ? null : resolved.reason,
  };
}

export function normalizeDomainHost(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  try {
    const u = /^https?:\/\//i.test(s) ? new URL(s) : new URL(`https://${s}`);
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    if (!u.hostname || (!u.hostname.includes('.') && u.hostname.toLowerCase() !== 'localhost')) return null;
    return u.hostname.toLowerCase();
  } catch {
    return null;
  }
}

const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const FORBIDDEN_EXTRA_HEADERS = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'upgrade', 'proxy-authorization']);

export function readAuthHeaders(raw, field = 'auth_headers') {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) return { error: `${field} must be an object of header names and values` };
  const entries = Object.entries(raw);
  if (!entries.length) return null;
  if (entries.length > 12) return { error: `${field} has too many headers; use at most 12` };
  const headers = {};
  let total = 0;
  for (const [key, value] of entries) {
    const name = String(key || '').trim();
    const lower = name.toLowerCase();
    if (!/^[A-Za-z0-9-]+$/.test(name) || FORBIDDEN_EXTRA_HEADERS.has(lower)) {
      return { error: `${field}: '${name.slice(0, 40)}' is not allowed` };
    }
    if (typeof value !== 'string' || !value.trim() || /[\r\n\0]/.test(value)) {
      return { error: `${field}: the value of '${name}' must be one line of text` };
    }
    total += name.length + value.length;
    headers[name] = value;
  }
  if (total > 8192) return { error: `${field} is too large; use at most 8 KB in all` };
  return { headers };
}

// Sign-in headers belong to the target they were given for: never to another host or port, or from HTTPS to HTTP.
// Nor to a link that could end the session or change data of the customer, unless it is the target itself.
const CHANGES_STATE = /(?:log|sign)[-_]?(?:out|off)|end[-_]?session|delete|remove|destroy|revoke|unsubscribe|deactivate|disable|cancel/i;
export function changesState(url) {
  const { pathname, search } = new URL(url);
  return CHANGES_STATE.test(`${pathname}${search}`.replace(/%([2-7][0-9a-f])/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))));
}
export function mayCarrySignIn(target, url) {
  const [given, next] = [new URL(target), new URL(url)];
  return next.host === given.host && [given.protocol, 'https:'].includes(next.protocol)
    && (next.href === given.href || !changesState(url));
}

function sanitizeExtraHeaders(extra) {
  const out = {};
  if (!extra || typeof extra !== 'object') return out;
  for (const [k, v] of Object.entries(extra)) {
    const key = String(k || '').trim();
    const lower = key.toLowerCase();
    if (!key || FORBIDDEN_EXTRA_HEADERS.has(lower)) continue;
    if (/[\r\n]/.test(key) || /[\r\n]/.test(String(v ?? ''))) continue;
    out[key] = String(v ?? '');
  }
  return out;
}

function requestPinned(url, ips, { timeoutMs, maxBytes, signal, headers, method = 'GET', body = null }) {
  return new Promise((resolve, reject) => {
    const { protocol, host, hostname, port, pathname, search } = new URL(url);
    const chunks = [];
    let size = 0;
    let answer = null;
    const finish = (err) => {
      if (!answer) return reject(err);
      const { res, tlsError } = answer;
      const resHeaders = new Headers();
      for (const [name, value] of Object.entries(res.headers)) {
        for (const item of [value].flat()) resHeaders.append(name, item);
      }
      return resolve({
        status: res.statusCode,
        headers: resHeaders,
        body: Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8'),
        truncated: size > maxBytes || !res.complete,
        tls_error: tlsError,
      });
    };
    const req = (protocol === 'https:' ? https : http).request({
      ...pinnedTo(ips, timeoutMs),
      protocol,
      hostname: hostname.replace(/^\[|\]$/g, ''),
      port,
      path: pathname + search,
      agent: false,
      rejectUnauthorized: false,
      method,
      headers: { ...headers, Host: host, Connection: 'close', ...(body ? { 'Content-Length': Buffer.byteLength(body) } : {}) },
      signal,
    }, (res) => {
      answer = { res, tlsError: res.socket.authorizationError ?? null };
      res.on('data', (chunk) => {
        chunks.push(chunk);
        size += chunk.length;
        if (size > maxBytes) res.destroy();
      });
      res.on('error', finish);
      res.on('close', finish);
    });
    req.on('error', (err) => finish(signal.aborted ? signal.reason : err));
    req.on('close', () => { if (!answer) finish(new Error('the connection was closed without an answer')); });
    req.end(body || undefined);
  });
}

export const scanIntervalMs = () => envInt('ISHASTRA_SCAN_MIN_INTERVAL_MS', 0, 0, 60_000);
// Extra time for a check that waits between its requests: the largest one sends about 290, and some more where a problem was found before.
// shortcut: at most 15 minutes for each check, enough for pauses up to 2.5 s; raise it when a program asks for a longer pause.
export const pauseBudgetMs = () => Math.min(350 * scanIntervalMs(), 900_000);

// The rate limit of a program counts per host, so all scans of this server share the turns of a host.
// shortcut: each server process keeps its own turns; share them in the database when several processes scan one host.
const nextTurn = new Map();
async function waitForTurn(url, signal) {
  const interval = scanIntervalMs();
  if (!interval) return;
  const { hostname } = new URL(url);
  const now = Date.now();
  for (const [host, at] of nextTurn) if (at <= now) nextTurn.delete(host);
  const turn = nextTurn.get(hostname) ?? now;
  nextTurn.set(hostname, turn + interval);
  await sleep(turn - now, null, { signal }).catch(() => signal.throwIfAborted());
}

async function requestTwice(url, ips, { beforeRetry, ...options }) {
  const finished = new AbortController();
  const signal = AbortSignal.any([options.signal, finished.signal]);
  const ask = () => requestPinned(url, ips, { ...options, signal });
  const first = ask();
  first.catch((err) => { if (err.code === 'ECONNREFUSED') finished.abort(); });
  try {
    return await Promise.any([first, sleep(options.timeoutMs / 2, null, { signal }).then(() => beforeRetry(signal)).then(ask)]);
  } catch (err) {
    throw err.errors[0];
  } finally {
    finished.abort();
  }
}

const CONNECTION_PROBLEMS = { TimeoutError: 'no answer in time', ECONNREFUSED: 'connection refused', ECONNRESET: 'connection reset' };

export async function runSafeHttpGet(rawUrl, opts = {}) {
  const timeoutMs = Math.max(500, Math.min(10_000, Number(opts.timeoutMs) || 3000));
  const maxBytes = Math.max(256, Math.min(MAX_BODY_BYTES, Number(opts.maxBytes) || 32_768));
  const method = String(opts.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
  const body = method === 'POST' && typeof opts.body === 'string' ? opts.body.slice(0, 65_536) : null;
  const signIn = sanitizeExtraHeaders(opts.headers);
  const probeHeaders = sanitizeExtraHeaders(opts.probeHeaders);
  let signInTarget = opts.signInTarget;
  const redirectChain = [];
  let url = String(rawUrl || '').trim();
  const failed = (blocked, reason) => ({ ok: false, blocked, status: 0, headers: new Headers(), body: '', reason, url, redirect_chain: redirectChain });

  while (redirectChain.length <= MAX_REDIRECTS) {
    if (opts.scopeDoc) {
      const gate = checkScopeGate(url, opts.scopeDoc);
      if (!gate.allowed) return failed(true, `Scope Gate blocked: ${gate.reason}`);
    }
    const resolved = await resolvePublicTarget(url, opts);
    if (!resolved.ok) return failed(resolved.blocked, resolved.reason);
    url = resolved.url;
    signInTarget ??= url;
    const headers = {
      Accept: '*/*',
      'User-Agent': 'IshAstra-SafeProbe/4.0 (+authorized-hygiene-check)',
      ...(mayCarrySignIn(signInTarget, url) ? signIn : {}),
      ...probeHeaders,
    };

    const beforeRequest = async (signal) => {
      await waitForTurn(url, signal);
      opts.onRequest?.();
    };

    let result;
    try {
      opts.signal?.throwIfAborted();
      await beforeRequest(opts.signal);
      const signal = AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(opts.signal ? [opts.signal] : [])]);
      if (opts.fetch) {
        const response = await opts.fetch(url, { method, redirect: 'manual', signal, headers, ...(body ? { body } : {}) });
        const text = await response.text();
        result = { status: response.status, headers: response.headers, body: text.slice(0, maxBytes), truncated: text.length > maxBytes, tls_error: null };
      } else {
        result = await requestTwice(url, resolved.ips, { timeoutMs, maxBytes, signal, headers, method, body, beforeRetry: beforeRequest });
      }
    } catch (err) {
      return failed(false, CONNECTION_PROBLEMS[err.name] || CONNECTION_PROBLEMS[err.code] || err.code || err.message);
    }

    const location = [301, 302, 303, 307, 308].includes(result.status) ? result.headers.get('location') : null;
    if (method === 'POST' || !opts.followRedirects || !location || !URL.canParse(location, url)) {
      return { ok: true, blocked: false, ...result, url, redirect_chain: redirectChain };
    }
    redirectChain.push(url);
    url = new URL(location, url).href;
  }
  return failed(false, 'too many redirects');
}

export function runSafeHttpPost(rawUrl, opts = {}) {
  return runSafeHttpGet(rawUrl, { ...opts, method: 'POST', followRedirects: false });
}

const parseCsp = (policy) => new Map(
  policy.toLowerCase().split(';').map((part) => part.trim().split(/\s+/)).filter(([name]) => name).map(([name, ...sources]) => [name, sources]),
);
const ANY_HOST = new Set(['*', 'http:', 'https:']);

function analyzeSecurityHeaders(headers) {
  const value = (name) => (headers.get(name) || '').trim();
  const hsts = value('strict-transport-security');
  const csp = value('content-security-policy');
  const referrer = value('referrer-policy');
  const frameOptions = value('x-frame-options');

  const policies = csp.split(',').map(parseCsp);
  const scriptRules = policies.map((p) => p.get('script-src') || p.get('default-src')).filter(Boolean);
  const frameRules = policies.map((p) => p.get('frame-ancestors')).filter(Boolean);
  const allScriptRules = (isWeak) => scriptRules.length > 0 && scriptRules.every(isWeak);
  const has = (rule, prefix) => rule.some((source) => source.startsWith(prefix));

  return {
    strict_transport_security: Boolean(hsts),
    content_security_policy: Boolean(csp),
    x_frame_options: frameRules.length
      ? frameRules.some((rule) => !rule.some((source) => ANY_HOST.has(source)))
      : frameOptions !== '' && frameOptions.split(',').every((v) => /^\s*(?:deny|sameorigin)\s*$/i.test(v)),
    x_content_type_options: value('x-content-type-options').toLowerCase().includes('nosniff'),
    referrer_policy: Boolean(referrer),
    strict_transport_security_value: hsts,
    hsts_max_age: Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? 0),
    hsts_include_subdomains: /includesubdomains/i.test(hsts),
    content_security_policy_value: csp,
    content_security_policy_report_only_value: value('content-security-policy-report-only'),
    csp_restricts_scripts: scriptRules.length > 0,
    csp_allows_unsafe_inline: allScriptRules((rule) => has(rule, "'unsafe-inline'") && !["'nonce-", "'sha", "'strict-dynamic'"].some((p) => has(rule, p))),
    csp_allows_unsafe_eval: allScriptRules((rule) => has(rule, "'unsafe-eval'")),
    csp_allows_wildcard: allScriptRules((rule) => rule.some((source) => ANY_HOST.has(source)) && !has(rule, "'strict-dynamic'")),
    referrer_policy_value: referrer,
    x_frame_options_value: frameOptions,
  };
}

export function detectAntiBotChallenge({ status, headers, body }) {
  const header = (name) => (headers.get(name) || '').toLowerCase();
  const page = [403, 429, 503].includes(status) ? body : '';
  const retryAfter = header('retry-after');
  const challenge = (provider) => ({ provider, status_code: status, retry_after: /^\d+$/.test(retryAfter) ? Number(retryAfter) : null });

  if (header('x-vercel-challenge-token') || header('x-vercel-mitigated').includes('challenge') || /vercel security checkpoint/i.test(page)) {
    return challenge('Vercel');
  }
  if (
    header('cf-mitigated').includes('challenge')
    || /just a moment\.\.\.|attention required!\s*\|\s*cloudflare|checking your browser before accessing|enable javascript and cookies to continue/i.test(page)
  ) {
    return challenge('Cloudflare');
  }
  return ['challenge', 'captcha'].includes(header('x-amzn-waf-action')) ? challenge('AWS WAF') : null;
}

const HEADER_CHECKS = ['strict_transport_security', 'content_security_policy', 'x_frame_options', 'x_content_type_options', 'referrer_policy'];

export async function runSafeHeaderProbe(rawDomain, opts = {}) {
  const raw = String(rawDomain || '').trim();
  const requestedUrl = /^https?:\/\//i.test(raw) ? raw : `https://${raw}/`;
  const started = Date.now();
  const res = await runSafeHttpGet(requestedUrl, { timeoutMs: 5000, maxBytes: 4096, ...opts });
  const probe = { checked_at: Math.floor(Date.now() / 1000), target: res.url || requestedUrl };
  if (res.blocked) return { ...probe, ok: false, blocked: true, mode: 'ssrf_blocked', reason: res.reason };

  const unchecked = { ...probe, ok: false, blocked: false, https_ok: null, headers_score: null, headers: {} };
  const { host } = new URL(probe.target);
  if (!res.ok) {
    return { ...unchecked, mode: 'sandbox_unreachable', reason: `Could not reach ${host} (${res.reason}). No headers were checked.` };
  }
  Object.assign(unchecked, { status_code: res.status, elapsed_ms: Date.now() - started, redirect_chain: res.redirect_chain, login_form: /\btype=["']?password/i.test(res.body) });
  const challenge = detectAntiBotChallenge(res);
  if (challenge) {
    return { ...unchecked, mode: 'challenge_blocked', challenge, reason: `${challenge.provider} anti-bot challenge detected (HTTP ${res.status}). No site headers were scored.` };
  }
  if (res.status >= 500) {
    return { ...unchecked, mode: 'sandbox_unreachable', reason: `${host} answered with the server error HTTP ${res.status}. No headers were checked.` };
  }

  const headers = analyzeSecurityHeaders(res.headers);
  const httpsOk = res.url.startsWith('https://') && !res.tls_error;
  const passed = HEADER_CHECKS.filter((name) => headers[name]).length + (httpsOk ? 1 : 0);
  return {
    ...unchecked,
    ok: true,
    mode: 'live_checked',
    https_ok: httpsOk,
    tls_error: res.tls_error,
    headers_score: Math.round((passed / (HEADER_CHECKS.length + 1)) * 100),
    headers,
  };
}
