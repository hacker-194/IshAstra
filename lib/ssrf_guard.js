import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { lookup as dnsLookup } from 'node:dns/promises';
import { checkScopeGate } from './scope_gate.js';

function extractMappedIpv4(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (h.startsWith('::ffff:')) {
    const tail = h.slice(7);
    if (net.isIPv4(tail)) return tail;
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1], 16);
      const lo = Number.parseInt(hexMatch[2], 16);
      return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    }
  }
  return null;
}

function isExplicitLoopbackIpOrHost(h) {
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '::ffff:127.0.0.1';
}

export function isPrivateOrBlockedHost(hostname, opts = {}) {
  let h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h.includes('%')) h = h.split('%')[0];
  if (opts.allowLoopback && isExplicitLoopbackIpOrHost(h)) {
    return false;
  }
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  if (
    h === '::1'
    || h === '::'
    || h === '0:0:0:0:0:0:0:1'
    || h === '0:0:0:0:0:0:0:0'
    || h.startsWith('fc')
    || h.startsWith('fd')
    || h.startsWith('fe80:')
    || h.startsWith('ff')
  ) {
    return true;
  }
  const mappedIpv4 = extractMappedIpv4(h);
  if (mappedIpv4) h = mappedIpv4;

  if (net.isIPv4(h)) {
    const parts = h.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/.test(h)) return true;
  return false;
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

export async function resolvePublicTarget(rawUrl, opts = {}) {
  const urlCheck = validateExternalUrl(rawUrl, opts);
  if (!urlCheck.valid) {
    return { ok: false, blocked: true, reason: urlCheck.reason, url: null, hostname: null, ips: [] };
  }
  const cleanHost = urlCheck.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (opts.allowLoopback && (cleanHost === '127.0.0.1' || cleanHost === '::1')) {
    return { ok: true, blocked: false, url: urlCheck.url, hostname: cleanHost, ips: [cleanHost] };
  }
  const lookupFn = opts.dnsLookup || dnsLookup;
  try {
    const records = await lookupFn(urlCheck.hostname, { all: true });
    const ips = records.map((r) => r.address);
    if (!ips.length) {
      return { ok: false, blocked: false, reason: `DNS lookup returned no addresses for ${urlCheck.hostname}`, url: urlCheck.url, hostname: urlCheck.hostname, ips: [] };
    }
    for (const ip of ips) {
      if (isPrivateOrBlockedHost(ip, opts)) {
        return { ok: false, blocked: true, reason: `DNS resolved ${urlCheck.hostname} to blocked IP ${ip}`, url: urlCheck.url, hostname: urlCheck.hostname, ips: [] };
      }
    }
    return { ok: true, blocked: false, url: urlCheck.url, hostname: urlCheck.hostname, ips };
  } catch (err) {
    return { ok: false, blocked: false, reason: `DNS lookup failed (${err.code || err.message})`, url: urlCheck.url, hostname: urlCheck.hostname, ips: [] };
  }
}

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

const FORBIDDEN_EXTRA_HEADERS = new Set(['host', 'connection', 'content-length', 'transfer-encoding', 'upgrade', 'proxy-authorization']);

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

// Fetch using the already-validated IP address so a second DNS lookup cannot rebind.
function requestPinned(urlObj, address, family, timeoutMs, bodyLimit = 0, signal = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(signal.reason || new DOMException('Aborted', 'AbortError'));
    }
    const lib = urlObj.protocol === 'https:' ? https : http;
    const hostname = urlObj.hostname.replace(/^\[|\]$/g, '');
    let req;
    const onAbort = () => {
      const err = signal?.reason || new DOMException('Aborted', 'AbortError');
      if (req) req.destroy(err);
      else reject(err);
    };
    const cleanupSignal = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    const safeHeaders = sanitizeExtraHeaders(extraHeaders);
    req = lib.request(
      {
        protocol: urlObj.protocol,
        hostname,
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: `${urlObj.pathname || '/'}${urlObj.search || ''}`,
        method: 'GET',
        agent: false,
        servername: urlObj.protocol === 'https:' ? hostname : undefined,
        headers: {
          Accept: '*/*',
          'User-Agent': 'IshAstra-SafeProbe/4.0 (+authorized-hygiene-check)',
          ...safeHeaders,
          Host: urlObj.host,
          Connection: 'close',
        },
        lookup: (_h, options, cb) => {
          if (typeof options === 'function') {
            cb = options;
            options = {};
          }
          if (options && typeof options === 'object' && options.all) {
            return cb(null, [{ address, family }]);
          }
          return cb(null, address, family);
        },
      },
      (res) => {
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (Array.isArray(v)) v.forEach((item) => headers.append(k, String(item)));
          else if (v !== undefined) headers.set(k, String(v));
        }
        if (!bodyLimit) {
          cleanupSignal();
          res.resume();
          return resolve({ status: res.statusCode || 0, headers, body: '' });
        }
        const chunks = [];
        let size = 0;
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          cleanupSignal();
          resolve({ status: res.statusCode || 0, headers, body: Buffer.concat(chunks).toString('utf8') });
        };
        res.on('data', (chunk) => {
          if (size >= bodyLimit) return;
          const slice = chunk.length > bodyLimit - size ? chunk.subarray(0, bodyLimit - size) : chunk;
          chunks.push(slice);
          size += slice.length;
          if (size >= bodyLimit) {
            res.destroy();
            finish();
          }
        });
        res.on('end', finish);
        res.on('close', finish);
        res.on('error', () => finish());
      },
    );
    req.setTimeout(timeoutMs, () => {
      const err = new Error('Request timed out');
      err.name = 'TimeoutError';
      req.destroy(err);
    });
    req.on('error', (err) => {
      cleanupSignal();
      reject(err);
    });
    req.end();
  });
}

// Validated, DNS-pinned HTTP GET with a bounded response body for live scanner checks.
// Redirect hops are re-validated against the SSRF guard and, when provided, the scope gate.
export async function runSafeHttpGet(rawUrl, opts = {}) {
  const timeoutMs = Math.max(500, Math.min(10000, Number(opts.timeoutMs) || 3000));
  const maxBytes = Math.max(256, Math.min(512 * 1024, Number(opts.maxBytes) || 32768));
  const followRedirects = opts.followRedirects === true;
  const maxRedirects = Math.max(0, Math.min(10, Number.isFinite(Number(opts.maxRedirects)) ? Number(opts.maxRedirects) : 5));
  const redirectChain = [];
  const visited = new Set();
  let currentUrl = String(rawUrl || '').trim();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    if (opts.scopeDoc) {
      const gate = checkScopeGate(currentUrl, opts.scopeDoc);
      if (!gate.allowed) {
        return {
          ok: false,
          blocked: true,
          status: 0,
          headers: new Headers(),
          body: '',
          reason: `Scope Gate blocked: ${gate.reason}`,
          url: currentUrl,
          redirect_chain: redirectChain,
        };
      }
    }
    const resolved = await resolvePublicTarget(currentUrl, opts);
    if (!resolved.ok) {
      return { ok: false, blocked: resolved.blocked, status: 0, headers: new Headers(), body: '', reason: resolved.reason, url: resolved.url, redirect_chain: redirectChain };
    }
    const { url: targetUrl, ips: resolvedIps } = resolved;
    let result;
    try {
      const safeHeaders = sanitizeExtraHeaders(opts.headers);
      if (opts.fetch) {
        const timeoutSig = AbortSignal.timeout(timeoutMs);
        const combinedSig = opts.signal ? AbortSignal.any([timeoutSig, opts.signal]) : timeoutSig;
        const response = await opts.fetch(targetUrl, {
          method: 'GET',
          redirect: 'manual',
          signal: combinedSig,
          headers: { 'User-Agent': 'IshAstra-SafeProbe/4.0 (+authorized-hygiene-check)', ...safeHeaders },
        });
        const body = String(await response.text()).slice(0, maxBytes);
        result = { status: response.status, headers: response.headers, body };
      } else {
        const pinnedIp = resolvedIps[0];
        const family = net.isIPv6(pinnedIp) ? 6 : 4;
        const pinned = await requestPinned(new URL(targetUrl), pinnedIp, family, timeoutMs, maxBytes, opts.signal || null, safeHeaders);
        result = { status: pinned.status, headers: pinned.headers, body: pinned.body };
      }
    } catch (err) {
      return {
        ok: false,
        blocked: false,
        status: 0,
        headers: new Headers(),
        body: '',
        reason: `Request failed (${err.name === 'TimeoutError' ? 'timeout' : (err.code || err.message)})`,
        url: targetUrl,
        redirect_chain: redirectChain,
      };
    }

    const location = result.headers.get('location') || '';
    const isRedirect = [301, 302, 303, 307, 308].includes(result.status);
    if (followRedirects && isRedirect && location) {
      let nextUrl;
      try {
        nextUrl = new URL(location, targetUrl).toString();
      } catch {
        return { ok: true, blocked: false, ...result, url: targetUrl, redirect_chain: redirectChain };
      }
      if (visited.has(targetUrl) || hop === maxRedirects) {
        return { ok: true, blocked: false, ...result, url: targetUrl, redirect_chain: redirectChain };
      }
      visited.add(targetUrl);
      redirectChain.push(targetUrl);
      currentUrl = nextUrl;
      continue;
    }
    return { ok: true, blocked: false, ...result, url: targetUrl, redirect_chain: redirectChain };
  }
  return { ok: false, blocked: false, status: 0, headers: new Headers(), body: '', reason: 'Too many redirects', url: currentUrl, redirect_chain: redirectChain };
}

function headerValue(headers, name) {
  if (!headers) return '';
  if (typeof headers.get === 'function') return String(headers.get(name) || '');
  const wanted = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === wanted) return String(headers[key] ?? '');
  }
  return '';
}

function parseCspDirectives(policy) {
  const directives = new Map();
  for (const part of String(policy || '').split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    directives.set(tokens[0].toLowerCase(), tokens.slice(1));
  }
  return directives;
}

// Parses header values once so findings can judge policy quality, not just presence.
export function analyzeSecurityHeaders(headers) {
  const csp = headerValue(headers, 'content-security-policy');
  const cspReportOnly = headerValue(headers, 'content-security-policy-report-only');
  const hsts = headerValue(headers, 'strict-transport-security');
  const referrer = headerValue(headers, 'referrer-policy');
  const xfo = headerValue(headers, 'x-frame-options');
  const xcto = headerValue(headers, 'x-content-type-options');
  const directives = parseCspDirectives(csp);
  const scriptSources = [...(directives.get('script-src') || []), ...(directives.get('default-src') || [])];
  const scriptText = scriptSources.join(' ');
  const hstsMaxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);

  return {
    checks: {
      strict_transport_security: Boolean(hsts),
      content_security_policy: Boolean(csp),
      x_frame_options: Boolean(xfo),
      x_content_type_options: xcto.toLowerCase().includes('nosniff'),
      referrer_policy: Boolean(referrer),
    },
    details: {
      strict_transport_security_value: hsts,
      hsts_max_age: hstsMaxAgeMatch ? Number(hstsMaxAgeMatch[1]) : 0,
      hsts_include_subdomains: /includesubdomains/i.test(hsts),
      content_security_policy_value: csp,
      content_security_policy_report_only_value: cspReportOnly,
      csp_has_script_src: directives.has('script-src'),
      csp_has_default_src: directives.has('default-src'),
      csp_has_frame_ancestors: directives.has('frame-ancestors'),
      csp_allows_unsafe_inline: /(^|[\s;])'unsafe-inline'(?=[\s;]|$)/i.test(scriptText),
      csp_allows_unsafe_eval: /(^|[\s;])'unsafe-eval'(?=[\s;]|$)/i.test(scriptText),
      csp_allows_wildcard: scriptSources.includes('*'),
      referrer_policy_value: referrer,
      x_frame_options_value: xfo,
    },
  };
}

function retryAfterSeconds(headers) {
  const raw = headerValue(headers, 'retry-after').trim();
  return /^\d+$/.test(raw) ? Number(raw) : null;
}

export function detectAntiBotChallenge(status, headers, body = '') {
  const lowerHeader = (name) => headerValue(headers, name).toLowerCase();
  const text = String(body || '').slice(0, 4096);
  const statusCode = Number.isFinite(Number(status)) ? Number(status) : null;

  if (
    headerValue(headers, 'x-vercel-challenge-token') !== ''
    || lowerHeader('x-vercel-mitigated').includes('challenge')
    || /vercel security checkpoint/i.test(text)
  ) {
    return { detected: true, provider: 'Vercel', status_code: statusCode, retry_after: retryAfterSeconds(headers), signal: 'vercel-security-checkpoint' };
  }

  if (
    lowerHeader('cf-mitigated').includes('challenge')
    || /just a moment\.\.\.|attention required!\s*\|\s*cloudflare|checking your browser before accessing|enable javascript and cookies to continue|cf-browser-verification|challenge-platform/i.test(text)
  ) {
    return { detected: true, provider: 'Cloudflare', status_code: statusCode, retry_after: retryAfterSeconds(headers), signal: 'cloudflare-challenge' };
  }

  const awsAction = lowerHeader('x-amzn-waf-action');
  if (awsAction === 'challenge' || awsAction === 'captcha') {
    return { detected: true, provider: 'AWS WAF', status_code: statusCode, retry_after: retryAfterSeconds(headers), signal: `aws-waf-${awsAction}` };
  }

  return { detected: false };
}

export async function runSafeHeaderProbe(rawDomain, opts = {}) {
  const checkedAt = Math.floor(Date.now() / 1000);
  const timeoutMs = Math.max(500, Math.min(10000, Number(opts.timeoutMs) || 5000));

  const host = normalizeDomainHost(rawDomain);
  if (!host) {
    return {
      ok: false,
      blocked: true,
      mode: 'invalid_target',
      checked_at: checkedAt,
      reason: 'Provide a valid public domain name (e.g., example.com.np).',
    };
  }
  const requestedUrl = /^https?:\/\//i.test(String(rawDomain || '').trim())
    ? String(rawDomain).trim()
    : `https://${host}/`;
  const resolved = await resolvePublicTarget(requestedUrl, opts);
  if (!resolved.ok) {
    const result = {
      ok: false,
      blocked: resolved.blocked,
      mode: resolved.blocked ? 'ssrf_blocked' : 'sandbox_unreachable',
      checked_at: checkedAt,
      reason: resolved.reason,
    };
    if (resolved.blocked) return result;
    return { ...result, target: resolved.url, https_ok: null, headers_score: null, headers: {} };
  }

  const started = Date.now();
  const probe = await runSafeHttpGet(requestedUrl, {
    timeoutMs,
    maxBytes: 2048,
    allowLoopback: opts.allowLoopback,
    dnsLookup: opts.dnsLookup,
    fetch: opts.fetch,
    signal: opts.signal,
    scopeDoc: opts.scopeDoc,
    headers: opts.headers,
    followRedirects: opts.followRedirects === true,
    maxRedirects: opts.maxRedirects,
  });
  const elapsedMs = Date.now() - started;
  if (!probe.ok) {
    if (probe.blocked) {
      return {
        ok: false,
        blocked: true,
        mode: 'ssrf_blocked',
        checked_at: checkedAt,
        target: probe.url || requestedUrl,
        reason: probe.reason,
      };
    }
    return {
      ok: false,
      blocked: false,
      mode: 'sandbox_unreachable',
      checked_at: checkedAt,
      target: probe.url || resolved.url,
      https_ok: null,
      headers_score: null,
      headers: {},
      reason: `Outbound HTTP probe could not reach ${resolved.hostname} (${probe.reason || 'request failed'}). No header values were fabricated.`,
    };
  }

  const challenge = detectAntiBotChallenge(probe.status, probe.headers, probe.body);
  if (challenge.detected) {
    return {
      ok: false,
      blocked: false,
      mode: 'challenge_blocked',
      checked_at: checkedAt,
      target: probe.url || resolved.url,
      requested_target: resolved.url,
      status_code: probe.status,
      elapsed_ms: elapsedMs,
      https_ok: null,
      headers_score: null,
      headers: {},
      challenge,
      redirect_chain: probe.redirect_chain || [],
      reason: `${challenge.provider} anti-bot challenge detected (HTTP ${probe.status}). No site headers were scored.`,
    };
  }

  const h = probe.headers;
  const analyzed = analyzeSecurityHeaders(h);
  const checks = analyzed.checks;
  const passedCount = Object.values(checks).filter(Boolean).length;
  const httpsOk = String(probe.url || '').startsWith('https://');
  const headersScore = Math.round(((passedCount + (httpsOk ? 1 : 0)) / 6) * 100);
  return {
    ok: true,
    blocked: false,
    mode: 'live_checked',
    checked_at: checkedAt,
    target: probe.url,
    requested_target: resolved.url,
    status_code: probe.status,
    elapsed_ms: elapsedMs,
    https_ok: httpsOk,
    headers_score: headersScore,
    headers_passed: passedCount,
    headers_total: 5,
    headers: { ...checks, ...analyzed.details },
    redirect_location: probe.status >= 300 && probe.status < 400 ? (h.get('location') || null) : null,
    redirect_chain: probe.redirect_chain || [],
    resolved_ip_count: resolved.ips.length,
  };
}
