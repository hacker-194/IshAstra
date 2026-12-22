// Scope-gated live checks: built-in HTTP/TCP checks and optional local scanner binaries.
// All HTTP checks use lib/ssrf_guard.js (public host validation + pinned DNS lookup).
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { lookup as dnsLookup } from 'node:dns/promises';
import {
  isPrivateOrBlockedHost,
  runSafeHttpGet,
  validateExternalUrl,
} from './ssrf_guard.js';

const EXTERNAL_BINARIES = {
  nmap: ['--version'],
  nuclei: ['-version'],
  nikto: ['-Version'],
  sqlmap: ['--version'],
};

const binaryCache = new Map();

export function externalScannersEnabled() {
  const raw = String(process.env.ISHASTRA_EXTERNAL_SCANNERS ?? '').trim().toLowerCase();
  return !['0', 'false', 'off', 'no'].includes(raw);
}

function runBinary(binary, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(
      binary,
      args,
      {
        timeout: timeoutMs,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
        env: { ...process.env, NO_COLOR: '1' },
      },
      (error, stdout, stderr) => {
        resolve({
          error,
          stdout: String(stdout || ''),
          stderr: String(stderr || ''),
          timedOut: Boolean(error?.killed || error?.signal === 'SIGTERM' || error?.code === 'ETIMEDOUT'),
        });
      },
    );
  });
}

export async function isBinaryAvailable(binary) {
  if (binaryCache.has(binary)) return binaryCache.get(binary);
  if (!externalScannersEnabled()) {
    binaryCache.set(binary, false);
    return false;
  }
  const args = EXTERNAL_BINARIES[binary] || ['--version'];
  const promise = runBinary(binary, args, 5000).then((res) => {
    const text = `${res.stdout}\n${res.stderr}`;
    return !res.error || (res.error.code !== 'ENOENT' && text.trim().length > 0);
  });
  binaryCache.set(binary, promise);
  return promise;
}

export async function getExternalScannerAvailability() {
  const entries = await Promise.all(
    Object.keys(EXTERNAL_BINARIES).map(async (binary) => [binary, await isBinaryAvailable(binary)]),
  );
  return Object.fromEntries(entries);
}

function finding(partial) {
  return {
    verification: 'live_scanner',
    confidence: 'high',
    ...partial,
  };
}

async function resolvePublicTarget(targetUrl, opts = {}) {
  const urlCheck = validateExternalUrl(targetUrl);
  if (!urlCheck.valid) return { ok: false, blocked: true, reason: urlCheck.reason };
  const lookupFn = opts.dnsLookup || dnsLookup;
  try {
    const records = await lookupFn(urlCheck.hostname, { all: true });
    const ips = records.map((r) => r.address);
    if (!ips.length) return { ok: false, blocked: false, reason: `DNS lookup returned no addresses for ${urlCheck.hostname}` };
    for (const ip of ips) {
      if (isPrivateOrBlockedHost(ip)) return { ok: false, blocked: true, reason: `Target resolves to blocked IP ${ip}` };
    }
    return { ok: true, blocked: false, url: urlCheck.url, hostname: urlCheck.hostname, ips };
  } catch (err) {
    return { ok: false, blocked: false, reason: `DNS lookup failed (${err.code || err.message})` };
  }
}

async function checkGitExposure(target, opts) {
  const started = Date.now();
  const origin = new URL(target).origin;
  const probes = [
    { path: '/.git/HEAD', label: 'Git metadata', severity: 'high', cwe: 'CWE-538', test: (b) => /^ref:\s+refs\//.test(b.trim()) || /^[0-9a-f]{40}\s*$/i.test(b.trim()) },
    { path: '/.git/config', label: 'Git config', severity: 'high', cwe: 'CWE-538', test: (b) => /\[core\]/i.test(b) && /\[remote/i.test(b) },
    { path: '/.env', label: 'Environment file', severity: 'critical', cwe: 'CWE-538', test: (b) => /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/.test(b) && !/^</.test(b.trim()) },
    { path: '/.svn/entries', label: 'SVN metadata', severity: 'medium', cwe: 'CWE-538', test: (b) => /^\s*(dir|file|\d+\s*$)/.test(b) && b.includes('\n') },
    { path: '/backup.zip', label: 'Backup archive', severity: 'high', cwe: 'CWE-530', test: (b, r) => /zip/i.test(r.headers.get('content-type') || '') || (r.status === 200 && /^PK\u0003\u0004/.test(b)) },
    { path: '/backup.sql', label: 'SQL backup', severity: 'high', cwe: 'CWE-530', test: (b, r) => /sql/i.test(r.headers.get('content-type') || '') || /(CREATE TABLE|INSERT INTO|-- MySQL dump)/i.test(b) },
  ];
  const findings = [];
  for (const probe of probes) {
    const res = await runSafeHttpGet(`${origin}${probe.path}`, { timeoutMs: 3000, maxBytes: 4096, ...opts });
    if (res.blocked) {
      return {
        run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `Exposure check blocked: ${res.reason}` },
        findings,
      };
    }
    if (!res.ok || res.status !== 200) continue;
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
  const findings = [];
  const root = await runSafeHttpGet(target, { timeoutMs: 4000, maxBytes: 65536, ...opts });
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
    const res = await runSafeHttpGet(link, { timeoutMs: 3000, maxBytes: 32768, ...opts });
    if (!res.ok) continue;
    crawled += 1;
    const titleMatch = /<title>\s*Index of\s*\//i.exec(res.body);
    if (titleMatch) {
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
  const origin = new URL(target).origin;
  const candidates = ['/openapi.json', '/swagger.json', '/v3/api-docs', '/api-docs', '/swagger/v1/swagger.json'];
  const findings = [];
  for (const p of candidates) {
    const res = await runSafeHttpGet(`${origin}${p}`, { timeoutMs: 3000, maxBytes: 256 * 1024, ...opts });
    if (res.blocked) {
      return { run: { state: 'blocked', elapsed_ms: Date.now() - started, detail: `OpenAPI check blocked: ${res.reason}` }, findings };
    }
    if (!res.ok || res.status !== 200) continue;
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
  return {
    run: { state: 'ok', elapsed_ms: Date.now() - started, detail: `Checked ${candidates.length} common OpenAPI/Swagger paths; none found.` },
    findings,
  };
}

async function checkTcp(target, opts) {
  const started = Date.now();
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

async function checkNmap(target, opts, timeBudgetMs) {
  const started = Date.now();
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) return { run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: 0, detail: `nmap not run: ${resolved.reason}` }, findings: [] };
  if (!(await isBinaryAvailable('nmap'))) return { run: { state: 'unavailable', elapsed_ms: 0, detail: 'nmap binary is not installed or external scanners are disabled.' }, findings: [] };
  const url = new URL(resolved.url);
  const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
  const res = await runBinary('nmap', ['-Pn', '-sT', '-T3', '--version-light', '-p', String(port), '-oX', '-', resolved.hostname], timeBudgetMs);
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
  const started = Date.now();
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) return { run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: 0, detail: `nuclei not run: ${resolved.reason}` }, findings: [] };
  if (!(await isBinaryAvailable('nuclei'))) return { run: { state: 'unavailable', elapsed_ms: 0, detail: 'nuclei binary is not installed or external scanners are disabled.' }, findings: [] };
  const args = [
    '-u', resolved.url,
    '-jsonl', '-silent', '-no-color', '-no-interactsh', '-disable-update-check',
    '-rl', '10', '-timeout', '5', '-retries', '0',
    '-etags', 'dos,fuzz,bruteforce,intrusive,headless',
  ];
  const res = await runBinary('nuclei', args, timeBudgetMs);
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
  const started = Date.now();
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) return { run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: 0, detail: `nikto not run: ${resolved.reason}` }, findings: [] };
  if (!(await isBinaryAvailable('nikto'))) return { run: { state: 'unavailable', elapsed_ms: 0, detail: 'nikto binary is not installed or external scanners are disabled.' }, findings: [] };
  const budgetSec = Math.max(10, Math.min(90, Math.floor(timeBudgetMs / 1000)));
  const args = ['-host', resolved.url, '-nointeractive', '-maxtime', `${budgetSec}s`, '-Tuning', '123b'];
  const res = await runBinary('nikto', args, timeBudgetMs + 5000);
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
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) return { run: { state: resolved.blocked ? 'blocked' : 'unreachable', elapsed_ms: 0, detail: `sqlmap not run: ${resolved.reason}` }, findings: [] };
  const url = new URL(resolved.url);
  if (!url.search) {
    return {
      run: { state: 'ok', elapsed_ms: 0, detail: 'sqlmap skipped: target URL has no query parameters to test.' },
      findings: [],
    };
  }
  if (!(await isBinaryAvailable('sqlmap'))) return { run: { state: 'unavailable', elapsed_ms: 0, detail: 'sqlmap binary is not installed or external scanners are disabled.' }, findings: [] };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-sqlmap-'));
  try {
    const args = [
      '-u', resolved.url,
      '--batch', '--smart', '--level=1', '--risk=1', '--threads=1',
      '--timeout=10', '--retries=0', '--crawl=0', '--output-dir', tmpDir,
    ];
    const res = await runBinary('sqlmap', args, timeBudgetMs);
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
  const handlers = {
    'ishastra-git-exposure': (budget) => checkGitExposure(target, opts),
    'ishastra-crawl': (budget) => checkCrawl(target, opts),
    'ishastra-openapi': (budget) => checkOpenApi(target, opts),
    'ishastra-tcp': (budget) => checkTcp(target, opts),
    nmap: (budget) => checkNmap(target, opts, budget),
    nuclei: (budget) => checkNuclei(target, opts, budget),
    nikto: (budget) => checkNikto(target, opts, budget),
    sqlmap: (budget) => checkSqlmap(target, opts, budget),
  };
  for (const adapterId of adapterIds) {
    if (adapterId === 'ishastra-http') continue;
    const meta = adapterList.find((a) => a.id === adapterId);
    const budgetMs = Math.max(5000, Number(meta?.time_budget_s || 30) * 1000);
    const handler = handlers[adapterId];
    if (!handler) {
      runs[adapterId] = {
        state: 'unavailable',
        elapsed_ms: 0,
        detail: meta?.detail || 'Not implemented in this build (no live check executed)',
      };
      continue;
    }
    try {
      const result = await handler(budgetMs);
      runs[adapterId] = result.run;
      findings.push(...(result.findings || []));
    } catch (err) {
      runs[adapterId] = {
        state: 'error',
        elapsed_ms: 0,
        detail: `Check failed: ${err?.message || 'unknown error'}`,
      };
    }
  }
  return { runs, findings };
}
