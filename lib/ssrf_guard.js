import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { lookup as dnsLookup } from 'node:dns/promises';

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

export function isPrivateOrBlockedHost(hostname) {
  let h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h.includes('%')) h = h.split('%')[0];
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

export function validateExternalUrl(rawUrl) {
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
  if (isPrivateOrBlockedHost(parsed.hostname)) {
    return { valid: false, reason: `Blocked loopback/private/link-local destination host: ${parsed.hostname}` };
  }
  return { valid: true, url: parsed.toString(), hostname: parsed.hostname };
}

export function normalizeDomainHost(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  try {
    const u = /^https?:\/\//i.test(s) ? new URL(s) : new URL(`https://${s}`);
    if (!['http:', 'https:'].includes(u.protocol)) return null;
    if (!u.hostname || !u.hostname.includes('.')) return null;
    return u.hostname.toLowerCase();
  } catch {
    return null;
  }
}

// Fetch using the already-validated IP address so a second DNS lookup cannot rebind.
function requestPinned(urlObj, address, family, timeoutMs, bodyLimit = 0) {
  return new Promise((resolve, reject) => {
    const lib = urlObj.protocol === 'https:' ? https : http;
    const hostname = urlObj.hostname.replace(/^\[|\]$/g, '');
    const req = lib.request(
      {
        protocol: urlObj.protocol,
        hostname,
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: `${urlObj.pathname || '/'}${urlObj.search || ''}`,
        method: 'GET',
        agent: false,
        servername: urlObj.protocol === 'https:' ? hostname : undefined,
        headers: {
          Host: urlObj.host,
          Accept: '*/*',
          Connection: 'close',
          'User-Agent': 'IshAstra-SafeProbe/4.0 (+authorized-hygiene-check)',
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
          res.resume();
          return resolve({ status: res.statusCode || 0, headers, body: '' });
        }
        const chunks = [];
        let size = 0;
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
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
    req.on('error', reject);
    req.end();
  });
}

// Validated, DNS-pinned HTTP GET with a bounded response body for live scanner checks.
export async function runSafeHttpGet(rawUrl, opts = {}) {
  const timeoutMs = Math.max(500, Math.min(10000, Number(opts.timeoutMs) || 3000));
  const maxBytes = Math.max(256, Math.min(512 * 1024, Number(opts.maxBytes) || 32768));
  const urlCheck = validateExternalUrl(rawUrl);
  if (!urlCheck.valid) {
    return { ok: false, blocked: true, status: 0, headers: new Headers(), body: '', reason: urlCheck.reason, url: null };
  }
  const lookupFn = opts.dnsLookup || dnsLookup;
  let resolvedIps = [];
  try {
    const records = await lookupFn(urlCheck.hostname, { all: true });
    resolvedIps = records.map((r) => r.address);
    if (!resolvedIps.length) {
      return { ok: false, blocked: false, status: 0, headers: new Headers(), body: '', reason: `DNS lookup returned no addresses for ${urlCheck.hostname}`, url: urlCheck.url };
    }
    for (const ip of resolvedIps) {
      if (isPrivateOrBlockedHost(ip)) {
        return { ok: false, blocked: true, status: 0, headers: new Headers(), body: '', reason: `DNS resolved ${urlCheck.hostname} to blocked IP ${ip}`, url: urlCheck.url };
      }
    }
  } catch (err) {
    return { ok: false, blocked: false, status: 0, headers: new Headers(), body: '', reason: `DNS lookup failed (${err.code || err.message})`, url: urlCheck.url };
  }
  try {
    let response;
    if (opts.fetch) {
      response = await opts.fetch(urlCheck.url, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers: { 'User-Agent': 'IshAstra-SafeProbe/4.0 (+authorized-hygiene-check)' },
      });
      const body = String(await response.text()).slice(0, maxBytes);
      return { ok: true, blocked: false, status: response.status, headers: response.headers, body, url: urlCheck.url };
    }
    const pinnedIp = resolvedIps[0];
    const family = net.isIPv6(pinnedIp) ? 6 : 4;
    response = await requestPinned(new URL(urlCheck.url), pinnedIp, family, timeoutMs, maxBytes);
    return { ok: true, blocked: false, status: response.status, headers: response.headers, body: response.body, url: urlCheck.url };
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      status: 0,
      headers: new Headers(),
      body: '',
      reason: `Request failed (${err.name === 'TimeoutError' ? 'timeout' : (err.code || err.message)})`,
      url: urlCheck.url,
    };
  }
}

export async function runSafeHeaderProbe(rawDomain, opts = {}) {
  const checkedAt = Math.floor(Date.now() / 1000);
  const timeoutMs = Math.max(500, Math.min(10000, Number(opts.timeoutMs) || 5000));
  const lookupFn = opts.dnsLookup || dnsLookup;
  const fetchFn = opts.fetch || fetch;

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
  const targetUrl = /^https?:\/\//i.test(String(rawDomain || '').trim())
    ? String(rawDomain).trim()
    : `https://${host}/`;
  const urlCheck = validateExternalUrl(targetUrl);
  if (!urlCheck.valid) {
    return {
      ok: false,
      blocked: true,
      mode: 'ssrf_blocked',
      checked_at: checkedAt,
      reason: urlCheck.reason,
    };
  }

  let resolvedIps = [];
  try {
    const records = await lookupFn(urlCheck.hostname, { all: true });
    resolvedIps = records.map((r) => r.address);
    if (!resolvedIps.length) {
      return {
        ok: false,
        blocked: false,
        mode: 'sandbox_unreachable',
        checked_at: checkedAt,
        target: urlCheck.url,
        https_ok: null,
        headers_score: null,
        headers: {},
        reason: `DNS lookup returned no addresses for ${urlCheck.hostname} in this runtime.`,
      };
    }
    for (const ip of resolvedIps) {
      if (isPrivateOrBlockedHost(ip)) {
        return {
          ok: false,
          blocked: true,
          mode: 'ssrf_blocked',
          checked_at: checkedAt,
          target: urlCheck.url,
          reason: `DNS resolved ${urlCheck.hostname} to blocked private/loopback/reserved IP ${ip}.`,
        };
      }
    }
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      mode: 'sandbox_unreachable',
      checked_at: checkedAt,
      target: urlCheck.url,
      https_ok: null,
      headers_score: null,
      headers: {},
      reason: `DNS unreachable in this runtime (${err.code || err.message}). Run on a network-connected host for live verification.`,
    };
  }

  try {
    const started = Date.now();
    let response;
    if (opts.fetch) {
      response = await fetchFn(urlCheck.url, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers: { 'User-Agent': 'IshAstra-SafeProbe/4.0 (+authorized-hygiene-check)' },
      });
    } else {
      const pinnedIp = resolvedIps[0];
      const family = net.isIPv6(pinnedIp) ? 6 : 4;
      response = await requestPinned(new URL(urlCheck.url), pinnedIp, family, timeoutMs);
    }
    const elapsedMs = Date.now() - started;
    const h = response.headers;
    const checks = {
      strict_transport_security: Boolean(h.get('strict-transport-security')),
      content_security_policy: Boolean(h.get('content-security-policy')),
      x_frame_options: Boolean(h.get('x-frame-options')),
      x_content_type_options: (h.get('x-content-type-options') || '').toLowerCase().includes('nosniff'),
      referrer_policy: Boolean(h.get('referrer-policy')),
    };
    const passedCount = Object.values(checks).filter(Boolean).length;
    const httpsOk = urlCheck.url.startsWith('https://');
    const headersScore = Math.round(((passedCount + (httpsOk ? 1 : 0)) / 6) * 100);
    return {
      ok: true,
      blocked: false,
      mode: 'live_checked',
      checked_at: checkedAt,
      target: urlCheck.url,
      status_code: response.status,
      elapsed_ms: elapsedMs,
      https_ok: httpsOk,
      headers_score: headersScore,
      headers_passed: passedCount,
      headers_total: 5,
      headers: checks,
      redirect_location: response.status >= 300 && response.status < 400 ? (h.get('location') || null) : null,
      resolved_ip_count: resolvedIps.length,
    };
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      mode: 'sandbox_unreachable',
      checked_at: checkedAt,
      target: urlCheck.url,
      https_ok: null,
      headers_score: null,
      headers: {},
      reason: `Outbound HTTP probe could not reach ${urlCheck.hostname} (${err.name === 'TimeoutError' ? `timeout after ${timeoutMs}ms` : (err.cause?.code || err.message)}). No header values were fabricated.`,
    };
  }
}
