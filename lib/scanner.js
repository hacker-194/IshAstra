// Scope-gated live checks: built-in HTTP/TCP checks and optional local scanner binaries.
// All HTTP checks use lib/ssrf_guard.js (public host validation + pinned DNS lookup).
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { checkScopeGate } from './scope_gate.js';
import { resolvePublicTarget, runSafeHttpGet } from './ssrf_guard.js';
import { createScopedEgressProxy } from './egress_proxy.js';
import { withScopedNetworkPolicy } from './network_guard.js';

const EXTERNAL_BINARIES = {
  nmap: ['--version'],
  nuclei: ['-version', '-disable-update-check'],
  nikto: ['-Version'],
  sqlmap: ['--version'],
};

const binaryCache = new Map();

function externalScannersEnabled() {
  const raw = String(process.env.ISHASTRA_EXTERNAL_SCANNERS ?? '').trim().toLowerCase();
  return !['0', 'false', 'off', 'no'].includes(raw);
}

function runBinary(binary, args, timeoutMs, extraEnv = {}, signal = null) {
  return new Promise((resolve) => {
    execFile(
      binary,
      args,
      {
        timeout: timeoutMs,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
        signal: signal || undefined,
        env: { ...process.env, NO_COLOR: '1', ...extraEnv },
      },
      (error, stdout, stderr) => {
        resolve({
          error,
          stdout: String(stdout || ''),
          stderr: String(stderr || ''),
          aborted: Boolean(error?.name === 'AbortError' || signal?.aborted),
          timedOut: Boolean(!signal?.aborted && (error?.killed || error?.signal === 'SIGTERM' || error?.code === 'ETIMEDOUT')),
        });
      },
    );
  });
}

async function isBinaryAvailable(binary, opts = {}) {
  if (typeof opts.isBinaryAvailable === 'function') {
    return opts.isBinaryAvailable(binary);
  }
  if (binaryCache.has(binary)) return binaryCache.get(binary);
  if (!externalScannersEnabled()) {
    binaryCache.set(binary, false);
    return false;
  }
  const args = EXTERNAL_BINARIES[binary] || ['--version'];
  const execFn = typeof opts.runBinary === 'function' ? opts.runBinary : runBinary;
  const promise = execFn(binary, args, 5000).then((res) => {
    const text = `${res.stdout}\n${res.stderr}`;
    return !res.error || (res.error.code !== 'ENOENT' && text.trim().length > 0);
  });
  binaryCache.set(binary, promise);
  return promise;
}

async function withOptionalEgressProxy(opts = {}, fn) {
  if (!('scopeDoc' in opts) || !opts.scopeDoc) {
    return fn(null, {});
  }
  const proxy = await createScopedEgressProxy({
    scopeDoc: opts.scopeDoc,
    allowLoopback: Boolean(opts.allowLoopback),
    dnsLookup: opts.dnsLookup,
    onBlocked: opts.onBlocked,
  });
  const proxyEnv = {
    HTTP_PROXY: proxy.url,
    HTTPS_PROXY: proxy.url,
    ALL_PROXY: proxy.url,
    http_proxy: proxy.url,
    https_proxy: proxy.url,
    all_proxy: proxy.url,
    NO_PROXY: '',
    no_proxy: '',
  };
  try {
    return await fn(proxy, proxyEnv);
  } finally {
    await proxy.close();
  }
}

function finding(partial) {
  return {
    verification: 'live_scanner',
    confidence: 'high',
    ...partial,
  };
}

function enforceAdapterScope(target, opts = {}) {
  if (!('scopeDoc' in opts)) return { allowed: true };
  const gate = checkScopeGate(target, opts.scopeDoc);
  if (!gate.allowed) {
    return {
      allowed: false,
      response: {
        run: { state: 'blocked', elapsed_ms: 0, detail: `Scope Gate blocked: ${gate.reason}` },
        findings: [],
      },
    };
  }
  return { allowed: true, gate };
}

async function resolveTargetOrigin(target, opts) {
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return { allowed: false, ...scoped.response.run };
  const res = await runSafeHttpGet(target, { ...opts, maxBytes: 256, followRedirects: true });
  if (res.blocked) {
    return { allowed: false, state: 'blocked', detail: `Scope Gate blocked: ${res.reason}` };
  }
  if (!res.ok) {
    return { allowed: false, state: 'unreachable', detail: `Target unreachable: ${res.reason}` };
  }
  return { allowed: true, origin: new URL(res.url).origin, url: res.url };
}

async function checkGitExposure(target, opts) {
  const started = Date.now();
  const base = await resolveTargetOrigin(target, opts);
  if (!base.allowed) {
    return { run: { state: base.state, elapsed_ms: Date.now() - started, detail: base.detail }, findings: [] };
  }
  const origin = base.origin;
  const probes = [
    { path: '/.git/HEAD', label: 'Git metadata', severity: 'high', cwe: 'CWE-538', test: (b) => /^ref:\s+refs\//.test(b.trim()) || /^[0-9a-f]{40}\s*$/i.test(b.trim()) },
    { path: '/.git/config', label: 'Git config', severity: 'high', cwe: 'CWE-538', test: (b) => /\[core\]/i.test(b) && /\[remote/i.test(b) },
    { path: '/.env', label: 'Environment file', severity: 'critical', cwe: 'CWE-538', test: (b) => /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/.test(b) && !/^</.test(b.trim()) },
    { path: '/.svn/entries', label: 'SVN metadata', severity: 'medium', cwe: 'CWE-538', test: (b) => /^\s*(dir|file|\d+\s*$)/.test(b) && b.includes('\n') },
    { path: '/backup.zip', label: 'Backup archive', severity: 'high', cwe: 'CWE-530', test: (b, r) => /zip/i.test(r.headers.get('content-type') || '') || (r.status === 200 && /^PK\u0003\u0004/.test(b)) },
    { path: '/backup.sql', label: 'SQL backup', severity: 'high', cwe: 'CWE-530', test: (b, r) => /sql/i.test(r.headers.get('content-type') || '') || /(CREATE TABLE|INSERT INTO|-- MySQL dump)/i.test(b) },
    { path: '/package.json', label: 'Package manifest', severity: 'low', cwe: 'CWE-538', test: (b, r) => /json/i.test(r.headers.get('content-type') || '') && /"name"\s*:/.test(b) && /"dependencies"\s*:/.test(b) },
    { path: '/Dockerfile', label: 'Dockerfile', severity: 'medium', cwe: 'CWE-538', test: (b, r) => !/html/i.test(r.headers.get('content-type') || '') && /^FROM\s+\S+/mi.test(b) && /^\s*(RUN|COPY|CMD|ENTRYPOINT)\s+/mi.test(b) },
    { path: '/docker-compose.yml', label: 'Docker Compose file', severity: 'medium', cwe: 'CWE-538', test: (b, r) => !/html/i.test(r.headers.get('content-type') || '') && /^\s*services\s*:/m.test(b) && /^\s*image\s*:/m.test(b) },
    { path: '/phpinfo.php', label: 'PHP info page', severity: 'medium', cwe: 'CWE-200', test: (b) => /PHP Version/i.test(b) && /phpinfo\(\)/i.test(b) },
  ];
  const findings = [];
  let reached = 0;
  let lastError = '';
  for (const probe of probes) {
    const res = await runSafeHttpGet(`${origin}${probe.path}`, { timeoutMs: 3000, maxBytes: 4096, ...opts });
    if (res.blocked) {
      return {
        run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Exposure check blocked: ${res.reason}` },
        findings,
      };
    }
    if (!res.ok) {
      lastError = res.reason || 'unreachable';
      continue;
    }
    reached += 1;
    if (res.status !== 200) continue;
    if (probe.test(res.body, res)) {
      findings.push(finding({
        title: `Exposed ${probe.label} File (${probe.path})`,
        severity: probe.severity,
        category: 'exposure',
        cwe: probe.cwe,
        evidence: `Live GET ${origin}${probe.path} returned HTTP 200 with ${probe.label} content (body not stored to avoid leaking secrets).`,
        remediation: `Block ${probe.path} at the web server/reverse proxy and remove the file from the public web root; rotate any exposed secrets.`,
      }));
    }
  }
  if (reached === 0 && lastError) {
    return {
      run: { state: 'unreachable', elapsed_ms: Date.now() - started, detail: `Exposure check unreachable: ${lastError}` },
      findings,
    };
  }
  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Checked ${probes.length} common exposure paths; ${findings.length} exposed file(s) found.`,
    },
    findings,
  };
}

async function checkCrawl(target, opts) {
  const started = Date.now();
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return scoped.response;
  const findings = [];
  const root = await runSafeHttpGet(target, { timeoutMs: 4000, maxBytes: 65536, ...opts, followRedirects: true });
  if (root.blocked) {
    return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Crawl blocked: ${root.reason}` }, findings };
  }
  if (!root.ok) {
    return { run: { state: 'unreachable', elapsed_ms: Date.now() - started, detail: `Crawl failed: ${root.reason}` }, findings };
  }
  const targetUrl = new URL(root.url);
  const serverHeader = root.headers.get('server') || '';
  const poweredBy = root.headers.get('x-powered-by') || '';
  if (serverHeader || poweredBy) {
    findings.push(finding({
      title: 'Server Technology Banner Disclosure',
      severity: 'low',
      category: 'disclosure',
      cwe: 'CWE-200',
      evidence: `Response headers expose ${[serverHeader && `Server: ${serverHeader}`, poweredBy && `X-Powered-By: ${poweredBy}`].filter(Boolean).join('; ')}.`,
      remediation: 'Remove or hide Server and X-Powered-By headers at the web server/reverse proxy.',
    }));
  }
  const linkRe = /(?:href|src)=["']([^"'#\s]+)["']/gi;
  const links = new Set();
  for (const match of root.body.matchAll(linkRe)) {
    try {
      const resolved = new URL(match[1], targetUrl);
      if (resolved.origin !== targetUrl.origin) continue;
      resolved.hash = '';
      links.add(resolved.toString());
      if (links.size >= 12) break;
    } catch {
      // ignore malformed link
    }
  }
  let crawled = 1;
  for (const link of links) {
    if (link === targetUrl.toString()) continue;
    const res = await runSafeHttpGet(link, { timeoutMs: 3000, maxBytes: 32768, ...opts, followRedirects: true });
    if (!res.ok) continue;
    crawled += 1;
    if (/<title>\s*Index of\s*\//i.test(res.body)) {
      findings.push(finding({
        title: 'Directory Listing Enabled',
        severity: 'medium',
        category: 'misconfiguration',
        cwe: 'CWE-548',
        evidence: `Live GET ${link} returned HTTP ${res.status} with an "Index of /" directory listing page.`,
        remediation: 'Disable auto-index directory listings on the web server.',
      }));
    }
  }
  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Crawled ${crawled} page(s) on ${targetUrl.host}.`,
    },
    findings,
  };
}

function openApiHasSecurity(spec) {
  if (spec.security && Array.isArray(spec.security) && spec.security.length > 0) return true;
  if (spec.securityDefinitions && Object.keys(spec.securityDefinitions).length > 0) return true;
  if (spec.components?.securitySchemes && Object.keys(spec.components.securitySchemes).length > 0) return true;
  for (const methods of Object.values(spec.paths || {})) {
    if (!methods || typeof methods !== 'object') continue;
    for (const op of Object.values(methods)) {
      if (op && typeof op === 'object' && Array.isArray(op.security) && op.security.length > 0) return true;
    }
  }
  return false;
}

async function checkOpenApi(target, opts) {
  const started = Date.now();
  const base = await resolveTargetOrigin(target, opts);
  if (!base.allowed) {
    return { run: { state: base.state, elapsed_ms: Date.now() - started, detail: base.detail }, findings: [] };
  }
  const origin = base.origin;
  const candidates = ['/openapi.json', '/swagger.json', '/v3/api-docs', '/api-docs', '/swagger/v1/swagger.json'];
  const findings = [];
  let reached = 0;
  let lastError = '';
  for (const p of candidates) {
    const res = await runSafeHttpGet(`${origin}${p}`, { timeoutMs: 3000, maxBytes: 256 * 1024, ...opts });
    if (res.blocked) {
      return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `OpenAPI check blocked: ${res.reason}` }, findings };
    }
    if (!res.ok) {
      lastError = res.reason || 'unreachable';
      continue;
    }
    reached += 1;
    if (res.status !== 200) continue;
    let spec;
    try {
      spec = JSON.parse(res.body);
    } catch {
      continue;
    }
    if (!spec || (!spec.openapi && !spec.swagger) || !spec.paths) continue;
    const pathCount = Object.keys(spec.paths).length;
    const hasSecurity = openApiHasSecurity(spec);
    findings.push(finding({
      title: hasSecurity ? 'Public OpenAPI Specification Exposed' : 'Exposed OpenAPI Specification Without Authentication Scheme',
      severity: hasSecurity ? 'info' : 'medium',
      category: 'api',
      cwe: hasSecurity ? 'CWE-200' : 'CWE-306',
      evidence: `Live GET ${origin}${p} returned a valid OpenAPI/Swagger document with ${pathCount} path(s); security schemes ${hasSecurity ? 'are' : 'are not'} defined.`,
      remediation: hasSecurity
        ? 'Restrict or document the public API specification if it exposes internal paths.'
        : 'Define authentication/authorization schemes for API operations and restrict the specification to intended audiences.',
    }));
    return {
      run: { state: 'ok', elapsed_ms: Date.now() - started, detail: `Found OpenAPI specification at ${p} (${pathCount} paths, security schemes: ${hasSecurity ? 'yes' : 'no'}).` },
      findings,
    };
  }
  if (reached === 0 && lastError) {
    return {
      run: { state: 'unreachable', elapsed_ms: Date.now() - started, detail: `OpenAPI check unreachable: ${lastError}` },
      findings,
    };
  }
  return {
    run: { state: 'ok', elapsed_ms: Date.now() - started, detail: `Checked ${candidates.length} common OpenAPI/Swagger paths; none found.` },
    findings,
  };
}

function getSetCookieHeaders(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === 'function') {
    return headers.getSetCookie().filter(Boolean);
  }
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

async function checkAuthzDifferential(target, opts) {
  const started = Date.now();
  const base = await resolveTargetOrigin(target, opts);
  if (!base.allowed) {
    return { run: { state: base.state, elapsed_ms: Date.now() - started, detail: base.detail }, findings: [] };
  }
  const origin = base.origin;
  const paths = ['/api/admin', '/admin', '/api/users', '/actuator/env'];
  const findings = [];
  let checked = 0;
  let lastError = '';

  for (const p of paths) {
    const baseRes = await runSafeHttpGet(`${origin}${p}`, { timeoutMs: 3000, maxBytes: 4096, ...opts });
    if (baseRes.blocked) {
      return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Authz check blocked: ${baseRes.reason}` }, findings };
    }
    if (!baseRes.ok) {
      lastError = baseRes.reason || 'unreachable';
      continue;
    }
    checked += 1;

    if (baseRes.status === 200) {
      const ctype = (baseRes.headers.get('content-type') || '').toLowerCase();
      const body = baseRes.body.trim();
      let jsonBody = false;
      if (body.startsWith('{') || body.startsWith('[')) {
        try { JSON.parse(body); jsonBody = true; } catch { /* not JSON */ }
      }
      const looksJsonApi = ctype.includes('application/json') || jsonBody;
      if (looksJsonApi && body.length > 2) {
        findings.push(finding({
          title: `Unauthenticated Privileged Endpoint Accessible (${p})`,
          severity: p.includes('admin') || p.includes('env') ? 'high' : 'medium',
          category: 'authz',
          cwe: 'CWE-306',
          verification: 'live_scanner',
          confidence: 'medium',
          evidence: `Unauthenticated GET ${origin}${p} returned HTTP 200 (${ctype || 'unknown content-type'}). Verify whether this endpoint requires authentication and RBAC.`,
          remediation: 'Require server-side authentication and explicit authorization checks before serving privileged API or admin routes.',
        }));
      }
      continue;
    }

    if (baseRes.status === 401 || baseRes.status === 403) {
      const spoofHeaders = [
        { name: 'X-Forwarded-For', headers: { 'X-Forwarded-For': '127.0.0.1' } },
        { name: 'X-Original-URL', headers: { 'X-Original-URL': p } },
      ];
      for (const variant of spoofHeaders) {
        const probeUrl = variant.name === 'X-Original-URL' ? `${origin}/` : `${origin}${p}`;
        const diffRes = await runSafeHttpGet(probeUrl, { timeoutMs: 3000, maxBytes: 2048, ...opts, headers: variant.headers });
        if (diffRes.blocked || !diffRes.ok) continue;
        if (diffRes.status === 200 && diffRes.body.trim().length > 0 && variant.name !== 'X-Original-URL') {
          findings.push(finding({
            title: `Header-Based Authorization Differential (${variant.name} on ${p})`,
            severity: 'high',
            category: 'authz',
            cwe: 'CWE-290',
            verification: 'live_scanner',
            confidence: 'medium',
            evidence: `Baseline GET ${origin}${p} returned HTTP ${baseRes.status}, while sending ${variant.name}: 127.0.0.1 returned HTTP ${diffRes.status}.`,
            remediation: 'Do not trust client-supplied forwarding or override headers for authentication or IP allowlist enforcement.',
          }));
        } else if (variant.name === 'X-Original-URL' && diffRes.status === 200 && baseRes.status === 403 && diffRes.body.includes(p)) {
          findings.push(finding({
            title: `Potential X-Original-URL Authorization Bypass (${p})`,
            severity: 'medium',
            category: 'authz',
            cwe: 'CWE-288',
            verification: 'live_scanner',
            confidence: 'low',
            evidence: `GET ${origin}${p} returned HTTP ${baseRes.status}, whereas GET ${origin}/ with X-Original-URL: ${p} returned HTTP 200 referencing ${p}.`,
            remediation: 'Strip untrusted X-Original-URL/X-Rewrite-URL headers at the edge proxy and enforce authorization on the canonical route.',
          }));
        }
      }
    }
  }

  if (checked === 0 && lastError) {
    return {
      run: {
        state: 'unreachable',
        elapsed_ms: Date.now() - started,
        detail: `Authz check unreachable: ${lastError}`,
      },
      findings,
    };
  }

  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Checked ${checked} privileged route(s) with unauthenticated and header-override differentials; ${findings.length} issue(s) noted.`,
    },
    findings,
  };
}

const RISKY_SSRF_PARAMS = ['url', 'uri', 'redirect', 'redirect_uri', 'redirect_url', 'callback', 'dest', 'destination', 'next', 'proxy', 'target', 'return', 'return_to', 'fetch', 'image_url'];

async function checkSsrfSurface(target, opts) {
  const started = Date.now();
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return scoped.response;
  const findings = [];
  const res = await runSafeHttpGet(target, { timeoutMs: 4000, maxBytes: 65536, ...opts, followRedirects: true });
  if (res.blocked) {
    return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `SSRF surface check blocked: ${res.reason}` }, findings };
  }
  if (!res.ok) {
    return { run: { state: 'unreachable', elapsed_ms: Date.now() - started, detail: `SSRF surface check failed: ${res.reason}` }, findings };
  }

  const parsedTarget = new URL(res.url);
  const flaggedParams = new Set();
  for (const key of parsedTarget.searchParams.keys()) {
    if (RISKY_SSRF_PARAMS.includes(key.toLowerCase())) flaggedParams.add(key);
  }
  for (const match of res.body.matchAll(/(?:href|action|src)=["']([^"'#]+)["']/gi)) {
    try {
      const candidate = new URL(match[1], parsedTarget);
      if (candidate.origin !== parsedTarget.origin) continue;
      for (const key of candidate.searchParams.keys()) {
        if (RISKY_SSRF_PARAMS.includes(key.toLowerCase())) flaggedParams.add(key);
      }
    } catch {
      // ignore malformed URLs
    }
  }

  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get('location') || '';
    if (loc) {
      try {
        const locUrl = new URL(loc, parsedTarget);
        if (locUrl.origin !== parsedTarget.origin) {
          findings.push(finding({
            title: 'Cross-Origin Redirect Observed',
            severity: 'low',
            category: 'ssrf-surface',
            cwe: 'CWE-601',
            verification: 'live_scanner',
            confidence: 'medium',
            evidence: `GET ${parsedTarget.origin}${parsedTarget.pathname} returned HTTP ${res.status} redirecting to ${locUrl.origin}${locUrl.pathname} (redirect was not followed).`,
            remediation: 'Restrict redirects to an explicit allowlist of trusted origins and relative paths.',
          }));
        }
      } catch {
        // ignore unparseable Location
      }
    }
  }

  if (flaggedParams.size > 0) {
    const list = [...flaggedParams].slice(0, 8).join(', ');
    findings.push(finding({
      title: 'URL/Redirect Query Parameters Present (Review for SSRF & Open Redirect)',
      severity: 'info',
      category: 'ssrf-surface',
      cwe: 'CWE-918',
      verification: 'live_scanner',
      confidence: 'medium',
      evidence: `Observed parameter name(s) that commonly accept URLs or redirect targets: ${list}. No out-of-band callback probe was sent.`,
      remediation: 'Validate URL schemes/hosts against an allowlist, block private/metadata IP ranges, and pin DNS lookups before any outbound fetch.',
    }));
  }

  // Test harmless same-host redirect reflection parameter only if none found yet? Keep passive & safe.
  const redirectProbeUrl = new URL(parsedTarget.origin + parsedTarget.pathname);
  redirectProbeUrl.searchParams.set('next', 'https://ishastra-redirect-check.invalid/');
  const redirRes = await runSafeHttpGet(redirectProbeUrl.toString(), { timeoutMs: 3000, maxBytes: 1024, ...opts });
  if (redirRes.ok && redirRes.status >= 300 && redirRes.status < 400) {
    const loc = redirRes.headers.get('location') || '';
    if (loc.includes('ishastra-redirect-check.invalid')) {
      findings.push(finding({
        title: 'Unvalidated Open Redirect via "next" Parameter',
        severity: 'medium',
        category: 'ssrf-surface',
        cwe: 'CWE-601',
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `GET ${redirectProbeUrl.origin}${redirectProbeUrl.pathname}?next=... returned HTTP ${redirRes.status} with Location reflecting the external test domain (not followed).`,
        remediation: 'Validate redirect parameters against relative paths or an explicit allowlist of approved hosts.',
      }));
    }
  }

  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Completed passive redirect and URL-parameter surface review (no OOB callback sent); ${findings.length} finding(s).`,
    },
    findings,
  };
}

async function checkDynamicValidation(target, opts) {
  const started = Date.now();
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return scoped.response;
  const findings = [];
  const probeOriginHeader = 'https://ishastra-cors-check.invalid';

  const res = await runSafeHttpGet(target, {
    timeoutMs: 4000,
    maxBytes: 32768,
    ...opts,
    followRedirects: true,
    headers: { Origin: probeOriginHeader },
  });
  if (res.blocked) {
    return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Dynamic validation blocked: ${res.reason}` }, findings };
  }
  if (!res.ok) {
    return { run: { state: 'unreachable', elapsed_ms: Date.now() - started, detail: `Dynamic validation failed: ${res.reason}` }, findings };
  }

  const acao = (res.headers.get('access-control-allow-origin') || '').trim();
  const acac = (res.headers.get('access-control-allow-credentials') || '').trim().toLowerCase() === 'true';
  if (acao === probeOriginHeader) {
    findings.push(finding({
      title: acac ? 'Arbitrary CORS Origin Reflection With Credentials' : 'Arbitrary CORS Origin Reflection',
      severity: acac ? 'high' : 'medium',
      category: 'cors',
      cwe: 'CWE-942',
      verification: 'live_scanner',
      confidence: 'high',
      evidence: `Sending Origin: ${probeOriginHeader} returned Access-Control-Allow-Origin: ${acao}${acac ? ' with Access-Control-Allow-Credentials: true' : ''}.`,
      remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and avoid reflecting arbitrary Origin headers.',
    }));
  } else if (acao === '*' && acac) {
    findings.push(finding({
      title: 'Overly Permissive Wildcard CORS With Credentials Header',
      severity: 'medium',
      category: 'cors',
      cwe: 'CWE-942',
      verification: 'live_scanner',
      confidence: 'high',
      evidence: 'Response returned Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.',
      remediation: 'Remove wildcard CORS on credentialed endpoints and specify explicit allowed origins.',
    }));
  }

  const nullOriginRes = await runSafeHttpGet(target, {
    timeoutMs: 3000,
    maxBytes: 8192,
    ...opts,
    followRedirects: true,
    headers: { Origin: 'null' },
  });
  if (nullOriginRes.ok) {
    const acaoNull = (nullOriginRes.headers.get('access-control-allow-origin') || '').trim();
    const acacNull = (nullOriginRes.headers.get('access-control-allow-credentials') || '').trim().toLowerCase() === 'true';
    if (acaoNull === 'null') {
      findings.push(finding({
        title: acacNull ? 'CORS Trusts Null Origin With Credentials' : 'CORS Trusts Null Origin',
        severity: acacNull ? 'high' : 'medium',
        category: 'cors',
        cwe: 'CWE-942',
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `Sending Origin: null returned Access-Control-Allow-Origin: null${acacNull ? ' with Access-Control-Allow-Credentials: true' : ''}. Sandboxed iframes and local files send a null Origin.`,
        remediation: 'Never allowlist the null origin. Use an explicit list of trusted HTTPS origins.',
      }));
    }
  }

  const cookies = getSetCookieHeaders(res.headers);
  const isHttps = res.url.startsWith('https://');
  for (const rawCookie of cookies.slice(0, 10)) {
    const name = rawCookie.split('=')[0].trim() || 'cookie';
    const lower = rawCookie.toLowerCase();
    const missing = [];
    if (isHttps && !lower.includes('; secure')) missing.push('Secure');
    if (!lower.includes('; httponly')) missing.push('HttpOnly');
    if (!lower.includes('; samesite=')) missing.push('SameSite');
    if (missing.length > 0) {
      findings.push(finding({
        title: `Cookie Missing Security Attribute(s): ${name}`,
        severity: missing.includes('Secure') || missing.includes('HttpOnly') ? 'low' : 'info',
        category: 'cookies',
        cwe: 'CWE-614',
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `Set-Cookie header for "${name}" is missing: ${missing.join(', ')}.`,
        remediation: 'Mark session/sensitive cookies with Secure, HttpOnly, and an appropriate SameSite policy.',
      }));
    }
  }

  // Harmless alphanumeric canary reflection check (verifies HTML output escaping without any executable payload)
  const canaryToken = `ishastracanary${Math.random().toString(36).slice(2, 8)}`;
  const canaryUrl = new URL(res.url);
  canaryUrl.searchParams.set('q', `${canaryToken}"`);
  const canaryRes = await runSafeHttpGet(canaryUrl.toString(), { timeoutMs: 3000, maxBytes: 32768, ...opts, followRedirects: true });
  if (canaryRes.ok && canaryRes.status === 200) {
    const ctype = (canaryRes.headers.get('content-type') || '').toLowerCase();
    if (ctype.includes('text/html') && canaryRes.body.includes(`${canaryToken}"`)) {
      findings.push(finding({
        title: 'Unencoded Query Parameter Reflected in HTML Response',
        severity: 'medium',
        category: 'xss-hygiene',
        cwe: 'CWE-79',
        verification: 'live_scanner',
        confidence: 'medium',
        evidence: `A harmless canary parameter containing a trailing quote was reflected unescaped in the text/html response at ${canaryUrl.origin}${canaryUrl.pathname}.`,
        remediation: 'Apply context-aware HTML output encoding to all user-controlled values rendered into HTML and enforce a strict Content-Security-Policy.',
      }));
    }
  }

  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Completed CORS reflection, ${cookies.length} cookie(s), and non-destructive canary encoding hygiene checks; ${findings.length} finding(s).`,
    },
    findings,
  };
}

async function checkMobileWellKnown(target, opts) {
  const started = Date.now();
  const base = await resolveTargetOrigin(target, opts);
  if (!base.allowed) {
    return { run: { state: base.state, elapsed_ms: Date.now() - started, detail: base.detail }, findings: [] };
  }
  const origin = base.origin;
  const paths = [
    { path: '/.well-known/assetlinks.json', label: 'Android App Links (assetlinks.json)' },
    { path: '/.well-known/apple-app-site-association', label: 'iOS Universal Links (apple-app-site-association)' },
  ];
  const findings = [];
  let foundCount = 0;
  let reached = 0;
  let lastError = '';

  for (const item of paths) {
    const res = await runSafeHttpGet(`${origin}${item.path}`, { timeoutMs: 3000, maxBytes: 32768, ...opts });
    if (res.blocked) {
      return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Mobile well-known check blocked: ${res.reason}` }, findings };
    }
    if (!res.ok) {
      lastError = res.reason || 'unreachable';
      continue;
    }
    reached += 1;
    if (res.status !== 200) continue;
    foundCount += 1;
    let parsed;
    try {
      parsed = JSON.parse(res.body);
    } catch {
      findings.push(finding({
        title: `Malformed ${item.label}`,
        severity: 'low',
        category: 'mobile',
        cwe: 'CWE-16',
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `GET ${origin}${item.path} returned HTTP 200 but the body is not valid JSON.`,
        remediation: 'Serve valid JSON with Content-Type: application/json over HTTPS.',
      }));
      continue;
    }
    if (!origin.startsWith('https://')) {
      findings.push(finding({
        title: `${item.label} Served Over Plaintext HTTP`,
        severity: 'medium',
        category: 'mobile',
        cwe: 'CWE-319',
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `GET ${origin}${item.path} succeeded over HTTP instead of HTTPS.`,
        remediation: 'Serve mobile deep-link association files exclusively over HTTPS without redirects.',
      }));
    } else if (item.path.includes('assetlinks') && Array.isArray(parsed) && parsed.some((e) => !e?.target?.sha256_cert_fingerprints?.length)) {
      findings.push(finding({
        title: 'Android App Links Entry Missing SHA-256 Certificate Fingerprint',
        severity: 'low',
        category: 'mobile',
        cwe: 'CWE-295',
        verification: 'live_scanner',
        confidence: 'medium',
        evidence: `One or more entries in ${item.path} omit sha256_cert_fingerprints.`,
        remediation: 'Pin the exact release signing SHA-256 certificate fingerprints for every authorized Android package.',
      }));
    }
  }

  if (reached === 0 && lastError) {
    return {
      run: {
        state: 'unreachable',
        elapsed_ms: Date.now() - started,
        detail: `Mobile well-known check unreachable: ${lastError}`,
      },
      findings,
    };
  }

  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Checked ${paths.length} mobile deep-link file(s) (${foundCount} present). Note: APK/IPA binary manifest review remains manual.`,
    },
    findings,
  };
}

async function checkCloudConfig(target, opts) {
  const started = Date.now();
  const base = await resolveTargetOrigin(target, opts);
  if (!base.allowed) {
    return { run: { state: base.state, elapsed_ms: Date.now() - started, detail: base.detail }, findings: [] };
  }
  const origin = base.origin;
  const probes = [
    { path: '/actuator/env', label: 'Spring Actuator env endpoint', severity: 'critical', cwe: 'CWE-200', test: (b) => /activeProfiles|propertySources|systemEnvironment/i.test(b) },
    { path: '/actuator/health', label: 'Spring Actuator health endpoint', severity: 'info', cwe: 'CWE-200', test: (b) => /"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE)"/i.test(b) },
    { path: '/metrics', label: 'Prometheus/runtime metrics endpoint', severity: 'medium', cwe: 'CWE-200', test: (b) => /^#\s*(HELP|TYPE)\s+/m.test(b) },
    { path: '/server-status', label: 'Apache server-status page', severity: 'medium', cwe: 'CWE-200', test: (b) => /Apache Server Status/i.test(b) },
    { path: '/config.json', label: 'Public runtime config.json', severity: 'medium', cwe: 'CWE-200', test: (b) => /"(apiKey|secret|token|clientId|database|bucket|endpoint)"/i.test(b) },
    { path: '/aws/credentials', label: 'Exposed AWS credentials file', severity: 'critical', cwe: 'CWE-538', test: (b) => /aws_access_key_id|aws_secret_access_key/i.test(b) },
    { path: '/.well-known/openid-configuration', label: 'OpenID Connect discovery document', severity: 'info', cwe: 'CWE-200', test: (b) => /"issuer"\s*:/.test(b) && /"authorization_endpoint"\s*:/.test(b) },
  ];
  const findings = [];
  let reached = 0;
  let lastError = '';
  for (const probe of probes) {
    const res = await runSafeHttpGet(`${origin}${probe.path}`, { timeoutMs: 3000, maxBytes: 16384, ...opts });
    if (res.blocked) {
      return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Cloud/config check blocked: ${res.reason}` }, findings };
    }
    if (!res.ok) {
      lastError = res.reason || 'unreachable';
      continue;
    }
    reached += 1;
    if (res.status !== 200) continue;
    if (probe.test(res.body)) {
      findings.push(finding({
        title: `Exposed ${probe.label} (${probe.path})`,
        severity: probe.severity,
        category: 'cloud-config',
        cwe: probe.cwe,
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `Live GET ${origin}${probe.path} returned HTTP 200 matching ${probe.label} indicators (response body not stored).`,
        remediation: probe.severity === 'info'
          ? 'Confirm this discovery/health endpoint is intentionally public and reveals no internal topology or credentials.'
          : `Restrict access to ${probe.path} to internal networks or authenticated operators and rotate any exposed secrets.`,
      }));
    }
  }

  if (reached === 0 && lastError) {
    return {
      run: {
        state: 'unreachable',
        elapsed_ms: Date.now() - started,
        detail: `Cloud/config check unreachable: ${lastError}`,
      },
      findings,
    };
  }

  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `Checked ${probes.length} runtime/cloud config endpoint(s); ${findings.length} exposure(s) found. Note: AWS/Azure/GCP IAM API review requires cloud credentials.`,
    },
    findings,
  };
}

async function checkTcp(target, opts) {
  const started = Date.now();
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return scoped.response;
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) {
    return {
      run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: Date.now() - started, detail: `TCP check skipped: ${resolved.reason}` },
      findings: [],
    };
  }
  const url = new URL(resolved.url);
  const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
  const banner = await new Promise((resolve) => {
    const socket = net.connect({ host: resolved.ips[0], port, timeout: 3000 });
    let data = '';
    const finish = (state) => {
      socket.destroy();
      resolve({ state, banner: data.slice(0, 200).replace(/[^\x20-\x7e]/g, ' ').trim() });
    };
    socket.once('connect', () => {
      socket.setTimeout(1200, () => finish('open'));
      socket.once('data', (chunk) => {
        data += chunk.toString('utf8');
        finish('open');
      });
      setTimeout(() => finish('open'), 1200);
    });
    socket.once('timeout', () => finish('closed'));
    socket.once('error', () => finish('closed'));
  });
  if (banner.state !== 'open') {
    return {
      run: { state: 'ok', elapsed_ms: Date.now() - started, detail: `TCP connect to ${resolved.hostname}:${port} was refused or timed out.` },
      findings: [],
    };
  }
  const findings = [];
  if (banner.banner) {
    findings.push(finding({
      title: 'TCP Service Banner Disclosure',
      severity: 'low',
      category: 'network',
      cwe: 'CWE-200',
      evidence: `TCP connect to ${resolved.hostname}:${port} returned banner: ${banner.banner.slice(0, 120)}`,
      remediation: 'Limit or obfuscate service banners where possible and restrict the port to intended clients.',
    }));
  }
  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `TCP ${resolved.hostname}:${port} is open${banner.banner ? ' and returned a banner' : ''}.`,
    },
    findings,
  };
}

async function prepareExternal(binary, target, opts) {
  const started = Date.now();
  if (opts.signal?.aborted) {
    return { response: { run: { state: 'cancelled', elapsed_ms: 0, detail: `${binary} cancelled before start` }, findings: [] } };
  }
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return { response: scoped.response };
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) {
    return { response: { run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: 0, detail: `${binary} not run: ${resolved.reason}` }, findings: [] } };
  }
  if (!(await isBinaryAvailable(binary, opts))) {
    return { response: { run: { state: 'unavailable', elapsed_ms: 0, detail: `${binary} binary is not installed or external scanners are disabled.` }, findings: [] } };
  }
  return { started, resolved };
}

async function checkNmap(target, opts, timeBudgetMs) {
  const prep = await prepareExternal('nmap', target, opts);
  if (prep.response) return prep.response;
  const { started, resolved } = prep;
  const url = new URL(resolved.url);
  const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
  const execFn = typeof opts.runBinary === 'function' ? opts.runBinary : runBinary;
  const res = await execFn(
    'nmap',
    ['-n', '-Pn', '-sT', '-T3', '--version-light', '-p', String(port), '-oX', '-', resolved.ips[0]],
    timeBudgetMs,
    {},
    opts.signal,
  );
  if (res.aborted || opts.signal?.aborted) {
    return { run: { state: 'cancelled', elapsed_ms: Date.now() - started, detail: 'nmap cancelled' }, findings: [] };
  }
  if (res.error && !res.stdout) {
    return { run: { state: res.timedOut ? 'timeout' : 'error', elapsed_ms: Date.now() - started, detail: `nmap failed (${res.timedOut ? 'timeout' : (res.error.code || res.error.message)}).` }, findings: [] };
  }
  const open = /<port[^>]*portid="(\d+)"[^>]*>\s*<state state="open"/.exec(res.stdout);
  const service = /<service name="([^"]*)"(?:[^>]*product="([^"]*)")?(?:[^>]*version="([^"]*)")?/.exec(res.stdout);
  const findings = [];
  if (open) {
    const serviceName = service?.[1] || '';
    const product = [service?.[2], service?.[3]].filter(Boolean).join(' ');
    if (product || serviceName) {
      findings.push(finding({
        title: 'Service Version Disclosure (nmap)',
        severity: 'info',
        category: 'network',
        cwe: 'CWE-200',
        verification: 'external_nmap',
        evidence: `nmap observed open TCP port ${port} (${serviceName || 'unknown service'}${product ? `, ${product}` : ''}).`,
        remediation: 'Patch/update the exposed service and hide version details where feasible.',
      }));
    } else {
      findings.push(finding({
        title: 'Open TCP Port Observed (nmap)',
        severity: 'info',
        category: 'network',
        cwe: 'CWE-200',
        verification: 'external_nmap',
        evidence: `nmap observed open TCP port ${port} on ${resolved.hostname}.`,
        remediation: 'Close unused ports and restrict access to the port.',
      }));
    }
  }
  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: open ? `nmap confirmed TCP port ${port} open on ${resolved.hostname}.` : `nmap completed: TCP port ${port} not reported open.`,
    },
    findings,
  };
}

const VALID_SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);

async function checkNuclei(target, opts, timeBudgetMs) {
  const prep = await prepareExternal('nuclei', target, opts);
  if (prep.response) return prep.response;
  const { started, resolved } = prep;
  const execFn = typeof opts.runBinary === 'function' ? opts.runBinary : runBinary;
  const res = await withOptionalEgressProxy(opts, (proxy, proxyEnv) => {
    const args = [
      '-u', resolved.url,
      '-dr',
      ...(proxy ? ['-proxy', proxy.url] : []),
      '-jsonl', '-silent', '-no-color', '-no-interactsh', '-disable-update-check',
      '-rl', '10', '-timeout', '5', '-retries', '0',
      '-etags', 'dos,fuzz,bruteforce,intrusive,headless',
    ];
    return execFn('nuclei', args, timeBudgetMs, proxyEnv, opts.signal);
  });
  if (res.aborted || opts.signal?.aborted) {
    return { run: { state: 'cancelled', elapsed_ms: Date.now() - started, detail: 'nuclei cancelled' }, findings: [] };
  }
  if (res.error && !res.stdout.trim()) {
    return { run: { state: res.timedOut ? 'timeout' : 'error', elapsed_ms: Date.now() - started, detail: `nuclei failed (${res.timedOut ? 'timeout' : (res.error.code || res.error.message)}).` }, findings: [] };
  }
  const findings = [];
  for (const line of res.stdout.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    let item;
    try { item = JSON.parse(trimmed); } catch { continue; }
    const sev = String(item.info?.severity || 'info').toLowerCase();
    const cwe = Array.isArray(item.info?.classification?.['cwe-id']) ? item.info.classification['cwe-id'][0] : undefined;
    findings.push(finding({
      title: `Nuclei: ${item.info?.name || item['template-id'] || 'Template match'}`,
      severity: VALID_SEVERITIES.has(sev) ? sev : 'info',
      category: 'nuclei',
      cwe: cwe || 'CWE-200',
      verification: 'external_nuclei',
      evidence: `Template ${item['template-id'] || 'unknown'} matched ${item['matched-at'] || resolved.url}.`,
      remediation: item.info?.remediation || item.info?.description || 'Review the matched template and remediate the reported issue.',
    }));
    if (findings.length >= 50) break;
  }
  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `nuclei completed with ${findings.length} match(es).`,
    },
    findings,
  };
}

async function checkNikto(target, opts, timeBudgetMs) {
  const prep = await prepareExternal('nikto', target, opts);
  if (prep.response) return prep.response;
  const { started, resolved } = prep;
  const budgetSec = Math.max(10, Math.min(90, Math.floor(timeBudgetMs / 1000)));
  const execFn = typeof opts.runBinary === 'function' ? opts.runBinary : runBinary;
  const res = await withOptionalEgressProxy(opts, (proxy, proxyEnv) => {
    const args = [
      '-host', resolved.url,
      ...(proxy ? ['-useproxy', proxy.url] : []),
      '-nointeractive', '-maxtime', `${budgetSec}s`, '-Tuning', '123b',
    ];
    return execFn('nikto', args, timeBudgetMs + 5000, proxyEnv, opts.signal);
  });
  if (res.aborted || opts.signal?.aborted) {
    return { run: { state: 'cancelled', elapsed_ms: Date.now() - started, detail: 'nikto cancelled' }, findings: [] };
  }
  if (res.error && !res.stdout.trim()) {
    return { run: { state: res.timedOut ? 'timeout' : 'error', elapsed_ms: Date.now() - started, detail: `nikto failed (${res.timedOut ? 'timeout' : (res.error.code || res.error.message)}).` }, findings: [] };
  }
  const findings = [];
  const skip = /^(Target IP|Target Hostname|Target Port|Target Server|Start Time|End Time|Server:|host\(s\) tested|Scan terminated|No web server found|\d+ host\(s\) tested)/i;
  for (const rawLine of res.stdout.split('\n')) {
    const line = rawLine.trim();
    if (!line.startsWith('+')) continue;
    const text = line.replace(/^\+\s*/, '').trim();
    if (!text || skip.test(text)) continue;
    const severe = /(vulnerable|injection|xss|sql|command|traversal|disclosure|remote|arbitrary)/i.test(text);
    findings.push(finding({
      title: `Nikto: ${text.slice(0, 80)}`,
      severity: severe ? 'medium' : 'low',
      category: 'nikto',
      cwe: 'CWE-200',
      verification: 'external_nikto',
      evidence: `Nikto result: ${text.slice(0, 280)}`,
      remediation: 'Review the reported path/configuration and harden the web server accordingly.',
    }));
    if (findings.length >= 50) break;
  }
  return {
    run: {
      state: 'ok',
      elapsed_ms: Date.now() - started,
      detail: `nikto completed with ${findings.length} item(s).`,
    },
    findings,
  };
}

async function checkSqlmap(target, opts, timeBudgetMs) {
  const started = Date.now();
  if (opts.signal?.aborted) {
    return { run: { state: 'cancelled', elapsed_ms: 0, detail: 'sqlmap cancelled before start' }, findings: [] };
  }
  const scoped = enforceAdapterScope(target, opts);
  if (!scoped.allowed) return scoped.response;
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) return { run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: 0, detail: `sqlmap not run: ${resolved.reason}` }, findings: [] };
  const url = new URL(resolved.url);
  if (!url.search) {
    return {
      run: { state: 'ok', elapsed_ms: 0, detail: 'sqlmap skipped: target URL has no query parameters to test.' },
      findings: [],
    };
  }
  if (!(await isBinaryAvailable('sqlmap', opts))) return { run: { state: 'unavailable', elapsed_ms: 0, detail: 'sqlmap binary is not installed or external scanners are disabled.' }, findings: [] };
  const execFn = typeof opts.runBinary === 'function' ? opts.runBinary : runBinary;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-sqlmap-'));
  try {
    const res = await withOptionalEgressProxy(opts, (proxy, proxyEnv) => {
      const args = [
        '-u', resolved.url,
        '--ignore-redirects',
        ...(proxy ? ['--proxy', proxy.url] : []),
        '--batch', '--smart', '--level=1', '--risk=1', '--threads=1',
        '--timeout=10', '--retries=0', '--crawl=0', '--output-dir', tmpDir,
      ];
      return execFn('sqlmap', args, timeBudgetMs, proxyEnv, opts.signal);
    });
    if (res.aborted || opts.signal?.aborted) {
      return { run: { state: 'cancelled', elapsed_ms: Date.now() - started, detail: 'sqlmap cancelled' }, findings: [] };
    }
    if (res.error && !res.stdout.trim() && !res.stderr.trim()) {
      return { run: { state: res.timedOut ? 'timeout' : 'error', elapsed_ms: Date.now() - started, detail: `sqlmap failed (${res.timedOut ? 'timeout' : (res.error.code || res.error.message)}).` }, findings: [] };
    }
    const output = `${res.stdout}\n${res.stderr}`;
    const vulnerable = /(is vulnerable|injectable|Parameter:\s+\S+)/i.test(output) && !/do not appear to be injectable/i.test(output);
    const findings = [];
    if (vulnerable) {
      const params = [...output.matchAll(/Parameter:\s*([^\s(]+)/gi)].map((m) => m[1]);
      findings.push(finding({
        title: 'SQL Injection Suspected (sqlmap)',
        severity: 'high',
        category: 'injection',
        cwe: 'CWE-89',
        verification: 'external_sqlmap',
        evidence: `sqlmap reported an injectable parameter on ${url.origin}${url.pathname}${params.length ? ` (${[...new Set(params)].join(', ')})` : ''}.`,
        remediation: 'Use parameterized queries and validate all user input; retest after fixing.',
      }));
    }
    return {
      run: {
        state: 'ok',
        elapsed_ms: Date.now() - started,
        detail: vulnerable ? 'sqlmap reported a possible SQL injection parameter (level 1, risk 1).' : 'sqlmap found no injectable parameter at level 1 / risk 1.',
      },
      findings,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Runs the live checks for every adapter in a profile (except ishastra-http, which the
 * server runs separately), respecting per-adapter time budgets.
 * Returns { runs: {adapter: {state, elapsed_ms, detail}}, findings: [...] }.
 */
export async function runAdapterScan(profile, target, adapterIds, adapterList, opts = {}) {
  const runs = {};
  const findings = [];
  const topScope = enforceAdapterScope(target, opts);
  const plugins = opts.plugins && typeof opts.plugins === 'object' ? opts.plugins : {};
  const handlers = {
    'ishastra-git-exposure': (budget, o) => checkGitExposure(target, o),
    'ishastra-crawl': (budget, o) => checkCrawl(target, o),
    'ishastra-openapi': (budget, o) => checkOpenApi(target, o),
    'ishastra-authz': (budget, o) => checkAuthzDifferential(target, o),
    'ishastra-ssrf-oob': (budget, o) => checkSsrfSurface(target, o),
    'ishastra-dynamic-validation': (budget, o) => checkDynamicValidation(target, o),
    'ishastra-mobile': (budget, o) => checkMobileWellKnown(target, o),
    'ishastra-cloud-config': (budget, o) => checkCloudConfig(target, o),
    'ishastra-tcp': (budget, o) => checkTcp(target, o),
    nmap: (budget, o) => checkNmap(target, o, budget),
    nuclei: (budget, o) => checkNuclei(target, o, budget),
    nikto: (budget, o) => checkNikto(target, o, budget),
    sqlmap: (budget, o) => checkSqlmap(target, o, budget),
  };

  for (const adapterId of adapterIds) {
    if (adapterId === 'ishastra-http') continue;
    if (opts.signal?.aborted) {
      runs[adapterId] = { state: 'cancelled', elapsed_ms: 0, detail: 'Assessment cancelled' };
      continue;
    }
    const meta = adapterList.find((a) => a.id === adapterId);
    const budgetMs = Math.max(5000, Number(meta?.time_budget_s || 30) * 1000);
    const customPlugin = plugins[adapterId];
    const handler = typeof customPlugin === 'function' ? customPlugin : handlers[adapterId];
    if (!handler) {
      runs[adapterId] = {
        state: 'unavailable',
        elapsed_ms: 0,
        detail: meta?.detail || 'Not implemented in this build (no live check executed)',
      };
      continue;
    }
    if (!topScope.allowed) {
      runs[adapterId] = topScope.response.run;
      continue;
    }
    let blockedEvent = null;
    const adapterOpts = {
      ...opts,
      onBlocked: (ev) => {
        blockedEvent = blockedEvent || ev;
        if (typeof opts.onBlocked === 'function') opts.onBlocked(ev);
      },
    };
    const invokeHandler = () => {
      if (typeof customPlugin === 'function') {
        return customPlugin(target, adapterOpts, budgetMs);
      }
      return handler(budgetMs, adapterOpts);
    };
    try {
      const result = 'scopeDoc' in opts && opts.scopeDoc
        ? await withScopedNetworkPolicy(
            {
              scopeDoc: opts.scopeDoc,
              allowLoopback: Boolean(opts.allowLoopback),
              onBlocked: adapterOpts.onBlocked,
            },
            () => invokeHandler(),
          )
        : await invokeHandler();
      if (opts.signal?.aborted && result?.run?.state !== 'blocked') {
        runs[adapterId] = result?.run?.state === 'cancelled'
          ? result.run
          : { state: 'cancelled', elapsed_ms: result?.run?.elapsed_ms || 0, detail: 'Assessment cancelled' };
      } else {
        runs[adapterId] = result.run;
      }
      findings.push(...(result.findings || []));
    } catch (err) {
      const isScopeBlock = String(err?.code || '').startsWith('SCOPE_GATE_') || blockedEvent !== null;
      runs[adapterId] = {
        state: isScopeBlock ? 'blocked' : (opts.signal?.aborted ? 'cancelled' : 'error'),
        elapsed_ms: 0,
        detail: isScopeBlock
          ? `Blocked at runtime network boundary: ${err?.message || blockedEvent?.reason}`
          : (opts.signal?.aborted ? 'Assessment cancelled' : `Check failed: ${err?.message || 'unknown error'}`),
      };
    }
  }
  return { runs, findings };
}
