import crypto from 'node:crypto';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { analyzeJwts, analyzeSecurityTxt, JWT_RE } from './adapters.js';
import { checkScopeGate } from './scope_gate.js';
import { detectAntiBotChallenge, pinnedTo, resolvePublicTarget, runSafeHttpGet, runSafeHttpPost, scanIntervalMs } from './ssrf_guard.js';
import { createScopedEgressProxy } from './egress_proxy.js';
import { withScopedNetworkPolicy } from './network_guard.js';

class Stopped extends Error {
  constructor(state, message) {
    super(message);
    this.state = state;
  }
}


const isUsable = (res) => res.ok && res.status !== 429 && res.status < 500 && !detectAntiBotChallenge(res);
function problemOf(res) {
  if (!res.ok) return res.reason;
  const challenge = detectAntiBotChallenge(res);
  return challenge ? `${challenge.provider} anti-bot challenge` : `HTTP ${res.status}`;
}
const typeOf = (res) => (res.headers.get('content-type') || '').toLowerCase();
const isHtml = (res) => typeOf(res).includes('html') || /^\s*</.test(res.body);

async function get(url, opts, { headers: probeHeaders, ...extra } = {}) {
  const res = await runSafeHttpGet(url, { timeoutMs: 5000, maxBytes: 65_536, ...opts, ...extra, probeHeaders });
  if (res.blocked) throw new Stopped('blocked', res.reason);
  return res;
}

// Opened with a sign-in, such a link could end the session or change data of the customer. It is opened without one.
const CHANGES_STATE = /(?:log|sign)[-_]?(?:out|off)|end[-_]?session|delete|remove|destroy|revoke|unsubscribe|deactivate|disable|cancel/i;
function withSafeSignIn(link, opts) {
  const { pathname, search } = new URL(link);
  return CHANGES_STATE.test(pathname + search) ? { ...opts, headers: undefined } : opts;
}

// Reads from the evidence of a finding where it was, so that a later scan looks there again even if no link leads to it.
const PLACE = /(?:"(?<param>[^"]+)" at |response from |anonymous GET |public at: |, )(?<url>https?:\/\/\S+?)(?=[.,]?(?:\s|$))(?: \(HTTP (?<status>\d{3})\))?/g;
export const placesOf = ({ check, evidence }) => [...evidence.matchAll(PLACE)]
  .map(({ groups: { param, url, status = 200 } }) => ({ check, param, url, status: Number(status) }));

async function openTarget(target, opts, extra) {
  const res = await get(target, opts, { followRedirects: true, ...extra });
  if (!isUsable(res)) throw new Stopped('unreachable', `The target gave no usable answer (${problemOf(res)}).`);
  return { res, url: new URL(res.url) };
}

const getUnknownPath = (origin, opts) => get(`${origin}/${crypto.randomUUID()}`, opts);

async function probePaths(origin, probes, opts, inspect) {
  const problems = [];
  for (const probe of probes) {
    const res = await get(`${origin}${probe.path}`, opts);
    const problem = isUsable(res) ? await inspect(probe, res) : problemOf(res);
    if (problem) problems.push(problem);
  }
  return problems;
}

function conclude(total, problems, detail) {
  if (!problems.length) return { state: 'ok', detail };
  const causes = [...new Set(problems)].join(', ');
  if (problems.length === total) throw new Stopped('unreachable', `None of ${total} requests got a usable answer (${causes}).`);
  return { state: 'incomplete', detail: `Only ${total - problems.length} of ${total} requests got a usable answer (${causes}). ${detail}` };
}

const EXPOSED_FILES = [
  { path: '/.git/HEAD', label: 'Git metadata', severity: 'high', cwe: 'CWE-538', test: (b) => /^(?:ref:\s+refs\/|[0-9a-f]{40}\s*$)/i.test(b.trim()) },
  { path: '/.git/config', label: 'Git config', severity: 'high', cwe: 'CWE-538', test: (b) => /\[core\]/i.test(b) && /\[remote/i.test(b) },
  { path: '/.env', label: 'Environment file', severity: 'critical', cwe: 'CWE-538', test: (b, res) => !isHtml(res) && /^[ \t]*[A-Z][A-Z0-9_]{2,}[ \t]*=[ \t]*\S/m.test(b) },
  { path: '/.svn/entries', label: 'SVN metadata', severity: 'medium', cwe: 'CWE-538', test: (b) => /^\d{1,2}[ \t\r]*\n\s*(?:dir\b|$)/.test(b) },
  { path: '/backup.zip', label: 'Backup archive', severity: 'high', cwe: 'CWE-530', test: (b, res) => typeOf(res).includes('zip') || b.startsWith('PK\u0003\u0004') },
  { path: '/backup.sql', label: 'SQL backup', severity: 'high', cwe: 'CWE-530', test: (b, res) => typeOf(res).includes('sql') || /(CREATE TABLE|INSERT INTO|-- MySQL dump)/i.test(b) },
  { path: '/package.json', label: 'Package manifest', severity: 'low', cwe: 'CWE-538', test: (b, res) => typeOf(res).includes('json') && /"name"\s*:/.test(b) && /"dependencies"\s*:/.test(b) },
  { path: '/Dockerfile', label: 'Dockerfile', severity: 'medium', cwe: 'CWE-538', test: (b, res) => !isHtml(res) && /^FROM[ \t]+\S/mi.test(b) && /^[ \t]*(RUN|COPY|CMD|ENTRYPOINT)[ \t]/mi.test(b) },
  { path: '/docker-compose.yml', label: 'Docker Compose file', severity: 'medium', cwe: 'CWE-538', test: (b, res) => !isHtml(res) && /^[ \t]*services[ \t]*:/m.test(b) && /^[ \t]*image[ \t]*:/m.test(b) },
  { path: '/phpinfo.php', label: 'PHP info page', severity: 'medium', cwe: 'CWE-200', test: (b) => /PHP Version/i.test(b) && /phpinfo\(\)/i.test(b) },
];

const RUNTIME_ENDPOINTS = [
  { path: '/actuator/env', label: 'Spring Actuator env endpoint', severity: 'critical', cwe: 'CWE-200', test: (b) => /activeProfiles|propertySources|systemEnvironment/i.test(b) },
  { path: '/actuator/health', label: 'Spring Actuator health endpoint', severity: 'info', cwe: 'CWE-200', test: (b) => /"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE)"/i.test(b) },
  { path: '/metrics', label: 'Prometheus/runtime metrics endpoint', severity: 'medium', cwe: 'CWE-200', test: (b) => /^#\s*(HELP|TYPE)\s+/m.test(b) },
  { path: '/server-status', label: 'Apache server-status page', severity: 'medium', cwe: 'CWE-200', test: (b) => /Apache Server Status/i.test(b) },
  { path: '/config.json', label: 'Public runtime config.json', severity: 'medium', cwe: 'CWE-200', test: (b) => /"(apiKey|secret|token|clientId|database|bucket|endpoint)"/i.test(b) },
  { path: '/aws/credentials', label: 'Exposed AWS credentials file', severity: 'critical', cwe: 'CWE-538', test: (b) => /aws_access_key_id|aws_secret_access_key/i.test(b) },
  { path: '/.well-known/openid-configuration', label: 'OpenID Connect discovery document', severity: 'info', cwe: 'CWE-200', test: (b) => /"issuer"\s*:/.test(b) && /"authorization_endpoint"\s*:/.test(b) },
];

async function reportExposed(probes, target, opts, report) {
  const { url: { origin } } = await openTarget(target, opts);
  const unknown = await getUnknownPath(origin, opts);
  const matches = (probe, res) => res.status === 200 && probe.test(res.body, res);
  let count = 0;
  const problems = await probePaths(origin, probes, opts, (probe, res) => {
    if (!matches(probe, res) || matches(probe, unknown)) return;
    count += 1;
    report(probe, `${origin}${probe.path}`);
  });
  return { problems, count };
}

async function checkGitExposure(target, opts, report) {
  const { problems, count } = await reportExposed(EXPOSED_FILES, target, opts, (probe, url) => report({
    title: `Exposed ${probe.label} File (${probe.path})`,
    severity: probe.severity,
    category: 'exposure',
    cwe: probe.cwe,
    evidence: `Live GET ${url} returned HTTP 200 with ${probe.label} content (body not stored to avoid leaking secrets).`,
    remediation: `Block ${probe.path} at the web server/reverse proxy and remove the file from the public web root; rotate any exposed secrets.`,
  }));
  return conclude(EXPOSED_FILES.length, problems, `Checked for ${EXPOSED_FILES.length} common exposed files; ${count} found.`);
}

async function checkCloudConfig(target, opts, report) {
  const { problems, count } = await reportExposed(RUNTIME_ENDPOINTS, target, opts, (probe, url) => report({
    title: `Exposed ${probe.label} (${probe.path})`,
    severity: probe.severity,
    category: 'cloud-config',
    cwe: probe.cwe,
    evidence: `Live GET ${url} returned HTTP 200 matching ${probe.label} indicators (response body not stored).`,
    remediation: probe.severity === 'info'
      ? 'Confirm this discovery/health endpoint is intentionally public and reveals no internal topology or credentials.'
      : `Restrict access to ${probe.path} to internal networks or authenticated operators and rotate any exposed secrets.`,
  }));
  return conclude(RUNTIME_ENDPOINTS.length, problems, `Checked ${RUNTIME_ENDPOINTS.length} runtime/cloud config endpoints; ${count} exposed. A review of AWS/Azure/GCP permissions needs cloud credentials and is not part of this check.`);
}

function readLinks(body, pageUrl, attributes) {
  const links = [];
  for (const [, link] of body.replaceAll('&amp;', '&').matchAll(new RegExp(`(?:${attributes})=["']([^"'#\\s]+)["']`, 'gi'))) {
    if (!URL.canParse(link, pageUrl)) continue;
    const url = new URL(link, pageUrl);
    if (url.origin === pageUrl.origin) links.push(url);
  }
  return links;
}

async function checkCrawl(target, opts, report) {
  const { res: root, url } = await openTarget(target, opts);
  const banner = [['Server', 'server'], ['X-Powered-By', 'x-powered-by']]
    .filter(([, name]) => root.headers.get(name))
    .map(([label, name]) => `${label}: ${root.headers.get(name)}`);
  if (banner.length) {
    report({
      title: 'Server Technology Banner Disclosure',
      severity: 'low',
      category: 'disclosure',
      cwe: 'CWE-200',
      evidence: `Response headers expose ${banner.join('; ')}.`,
      remediation: 'Remove or hide Server and X-Powered-By headers at the web server/reverse proxy.',
    });
  }

  const pages = [[url.href, root]];
  const earlier = opts.revisit.map((place) => place.url);
  const linked = readLinks(root.body, url, 'href|src').map((link) => link.href).filter((link) => link !== url.href);
  const links = new Set([...earlier.filter((link) => link !== url.href), ...[...new Set(linked)].slice(0, 12)]);
  const problems = [];
  for (const link of links) {
    const page = await runSafeHttpGet(link, { timeoutMs: 5000, maxBytes: 32_768, ...withSafeSignIn(link, opts), followRedirects: true });
    if (page.blocked && !earlier.includes(link)) continue;
    if (isUsable(page)) pages.push([link, page]);
    else problems.push(problemOf(page));
  }
  const listings = pages.filter(([, page]) => /<title>\s*Index of\s*\//i.test(page.body)).map(([link]) => link);
  if (listings.length) {
    report({
      title: 'Directory Listing Enabled',
      severity: 'medium',
      category: 'misconfiguration',
      cwe: 'CWE-548',
      evidence: `An "Index of /" directory listing is public at: ${listings.join(', ')}.`,
      remediation: 'Disable auto-index directory listings on the web server.',
    });
  }
  return conclude(pages.length + problems.length, problems, `Crawled ${pages.length} page(s) on ${url.host}.`);
}

function openApiHasSecurity(spec) {
  const operations = Object.values(spec.paths).flatMap((methods) => Object.values(methods ?? {}));
  return [spec, ...operations].some((part) => Array.isArray(part?.security) && part.security.length > 0)
    || [spec.securityDefinitions, spec.components?.securitySchemes].some((schemes) => Object.keys(schemes ?? {}).length > 0);
}

function readRoutes({ paths, security, securityDefinitions, components }, origin) {
  const hasSchemes = Object.keys(securityDefinitions || components?.securitySchemes || {}).length > 0;
  const routes = { secured: [], open: [] };
  for (const [route, methods] of Object.entries(paths)) {
    const operation = methods?.get;
    const example = route.replace(/\{[^}]*\}/g, '1');
    if (!operation || typeof operation !== 'object' || !route.startsWith('/') || !URL.canParse(example, origin)) continue;
    const url = new URL(example, origin);
    if (url.origin !== origin) continue;
    const rules = [operation.security, security].find(Array.isArray);
    routes[(rules ? rules.length > 0 : hasSchemes) ? 'secured' : 'open'].push(url.pathname + url.search);
  }
  return routes;
}

async function checkOpenApi(target, opts, report) {
  const { url: { origin } } = await openTarget(target, opts);
  const probes = ['/openapi.json', '/swagger.json', '/v3/api-docs', '/api-docs', '/swagger/v1/swagger.json'].map((p) => ({ path: p }));
  let found = null;
  const problems = await probePaths(origin, probes, { ...opts, maxBytes: 5 * 1024 * 1024 }, (probe, res) => {
    if (found || res.status !== 200 || !/^\s*\{/.test(res.body)) return null;
    if (res.truncated) return 'a document is too large or too slow to read';
    try {
      const spec = JSON.parse(res.body);
      if ((spec.openapi || spec.swagger) && spec.paths) found = { path: probe.path, spec };
    } catch {
    }
    return null;
  });
  const earlier = opts.revisit.map(({ url }) => url.slice(new URL(url).origin.length));
  const none = `Checked ${probes.length} common OpenAPI/Swagger paths; none found.`;
  if (!found && !earlier.length) return conclude(probes.length, problems, none);

  const pathCount = Object.keys(found?.spec.paths ?? {}).length;
  const hasSecurity = Boolean(found) && openApiHasSecurity(found.spec);
  if (found) report({
    title: hasSecurity ? 'Public OpenAPI Specification Exposed' : 'Exposed OpenAPI Specification Without Authentication Scheme',
    severity: hasSecurity ? 'info' : 'medium',
    category: 'api',
    cwe: hasSecurity ? 'CWE-200' : 'CWE-306',
    evidence: `Live GET ${origin}${found.path} returned a valid OpenAPI/Swagger document with ${pathCount} path(s); security schemes ${hasSecurity ? 'are' : 'are not'} defined.`,
    remediation: hasSecurity
      ? 'Restrict or document the public API specification if it exposes internal paths.'
      : 'Define authentication/authorization schemes for API operations and restrict the specification to intended audiences.',
  });

  const documented = found ? readRoutes(found.spec, origin) : { secured: [], open: [] };
  const routes = [...new Set([...earlier.filter((route) => !documented.open.includes(route)), ...documented.secured.slice(0, 10)])];
  let probed = 0;
  let openCount = 0;
  if (routes.length) {
    const anonymous = { ...opts };
    delete anonymous.headers;
    const catchAll = isOpenJson(await getUnknownPath(origin, anonymous));
    for (const route of routes) {
      const res = await get(`${origin}${route}`, anonymous).catch((err) => ({ ok: false, reason: err.message }));
      if (!isUsable(res)) { problems.push(problemOf(res)); continue; }
      probed += 1;
      if (catchAll || !isOpenJson(res)) continue;
      openCount += 1;
      report({
        title: `Documented API Endpoint Accessible Without Authentication (GET ${route})`,
        severity: 'medium',
        category: 'api',
        cwe: 'CWE-306',
        evidence: `${documented.secured.includes(route) ? 'The' : 'An earlier'} OpenAPI document declares security for GET ${route}, but an anonymous GET ${origin}${route} returned HTTP 200 (${typeOf(res) || 'unknown content-type'}).`,
        remediation: 'Require authentication and an authorization check on this endpoint, or mark it as public (security: []) in the OpenAPI document if that is intended.',
      });
    }
  }
  const contract = routes.length
    ? `${openCount} of ${probed} tested secured GET endpoint(s) answered without authentication.`
    : 'No documented GET endpoint that declares security was available to test.';
  const summary = found ? `Found an OpenAPI specification at ${found.path} (${pathCount} paths, security schemes: ${hasSecurity ? 'yes' : 'no'}).` : none;
  return conclude(probes.length + routes.length, problems, `${summary} ${contract}`);
}

const DENIAL = /unauthori[sz]ed|unauthenticated|forbidden|access denied|permission denied|not (?:logged in|authenticated|authorized)|(?:authentication|authorization|log ?in|sign[- ]?in|token|api key) (?:is )?(?:required|missing|needed|invalid)/i;

function isOpenJson(res) {
  const body = res.body.trim();
  const isJson = typeOf(res).includes('json') || /^[[{]/.test(body);
  return res.status === 200 && isJson && !isHtml(res) && body.length > 2 && !(body.length < 1000 && DENIAL.test(body));
}

async function checkAuthzDifferential(target, opts, report) {
  const { url: { origin } } = await openTarget(target, opts);
  const anonymous = { ...opts };
  delete anonymous.headers;
  const unknown = await getUnknownPath(origin, anonymous);
  const probes = ['/api/admin', '/admin', '/api/users', '/actuator/env', '/api/v1/accounts', '/api/v1/payments', '/api/v1/transactions'].map((p) => ({ path: p }));
  let count = 0;
  const add = (finding) => { count += 1; report({ category: 'authz', confidence: 'medium', ...finding }); };

  const problems = await probePaths(origin, probes, anonymous, async ({ path: route }, res) => {
    if (isOpenJson(res) && !isOpenJson(unknown)) {
      add({
        title: `Unauthenticated Privileged Endpoint Accessible (${route})`,
        severity: route === '/api/users' ? 'medium' : 'high',
        cwe: 'CWE-306',
        evidence: `Unauthenticated GET ${origin}${route} returned HTTP 200 (${typeOf(res) || 'unknown content-type'}). Verify whether this endpoint requires authentication and RBAC.`,
        remediation: 'Require server-side authentication and explicit authorization checks before serving privileged API or admin routes.',
      });
    }
    if (![401, 403].includes(res.status)) return null;

    const forwarded = await get(`${origin}${route}`, anonymous, { headers: { 'X-Forwarded-For': '127.0.0.1' } });
    if (!isUsable(forwarded)) return problemOf(forwarded);
    if (forwarded.status === 200 && forwarded.body.trim()) {
      add({
        title: `Header-Based Authorization Differential (X-Forwarded-For on ${route})`,
        severity: 'high',
        cwe: 'CWE-290',
        evidence: `Baseline GET ${origin}${route} returned HTTP ${res.status}, while sending X-Forwarded-For: 127.0.0.1 returned HTTP 200.`,
        remediation: 'Do not trust client-supplied forwarding or override headers for authentication or IP allowlist enforcement.',
      });
    }
    if (res.status !== 403) return null;

    const override = await get(`${origin}/`, anonymous, { headers: { 'X-Original-URL': route } });
    const control = await get(`${origin}/`, anonymous, { headers: { 'X-Original-URL': `/${crypto.randomUUID()}` } });
    if (override.status === 200 && isUsable(control) && control.status !== 200) {
      add({
        title: `Potential X-Original-URL Authorization Bypass (${route})`,
        severity: 'medium',
        cwe: 'CWE-288',
        confidence: 'low',
        evidence: `GET ${origin}${route} returned HTTP 403, whereas GET ${origin}/ with X-Original-URL: ${route} returned HTTP 200 (HTTP ${control.status} for a path that does not exist).`,
        remediation: 'Strip untrusted X-Original-URL/X-Rewrite-URL headers at the edge proxy and enforce authorization on the canonical route.',
      });
    }
    const unanswered = [override, control].find((answer) => !isUsable(answer));
    return unanswered ? problemOf(unanswered) : null;
  });
  return conclude(probes.length, problems, `Checked ${probes.length} privileged and payment routes without a login and with header overrides; ${count} issue(s) noted.`);
}

const URL_PARAMETERS = new Set(['url', 'uri', 'redirect', 'redirect_uri', 'redirect_url', 'callback', 'dest', 'destination', 'next', 'proxy', 'target', 'return', 'return_to', 'fetch', 'image_url']);

async function checkSsrfSurface(target, opts, report) {
  const { res, url } = await openTarget(target, opts);
  const parameters = [url, ...readLinks(res.body, url, 'href|action|src')]
    .flatMap((link) => [...link.searchParams.keys()])
    .filter((name) => URL_PARAMETERS.has(name.toLowerCase()));
  if (parameters.length) {
    report({
      title: 'URL/Redirect Query Parameters Present (Review for SSRF & Open Redirect)',
      severity: 'info',
      category: 'ssrf-surface',
      cwe: 'CWE-918',
      confidence: 'medium',
      evidence: `Observed parameter name(s) that commonly accept URLs or redirect targets: ${[...new Set(parameters)].slice(0, 8).join(', ')}. No out-of-band callback probe was sent.`,
      remediation: 'Validate URL schemes/hosts against an allowlist, block private/metadata IP ranges, and pin DNS lookups before any outbound fetch.',
    });
  }

  const elsewhere = 'ishastra-redirect-check.invalid';
  const page = `${url.origin}${url.pathname}`;
  const redirect = await get(`${page}?next=${encodeURIComponent(`https://${elsewhere}/`)}`, opts);
  const location = redirect.status >= 300 && redirect.status < 400 ? redirect.headers.get('location') : null;
  if (location && URL.canParse(location, page) && new URL(location, page).hostname === elsewhere) {
    report({
      title: 'Unvalidated Open Redirect via "next" Parameter',
      severity: 'medium',
      category: 'ssrf-surface',
      cwe: 'CWE-601',
      evidence: `GET ${page}?next=... returned HTTP ${redirect.status} with Location reflecting the external test domain (not followed).`,
      remediation: 'Validate redirect parameters against relative paths or an explicit allowlist of approved hosts.',
    });
  }
  return conclude(2, isUsable(redirect) ? [] : [problemOf(redirect)], 'Reviewed redirects and URL parameters (no OOB callback sent).');
}

function readCors(res) {
  return {
    origin: (res.headers.get('access-control-allow-origin') || '').trim(),
    credentials: /^\s*true\s*$/i.test(res.headers.get('access-control-allow-credentials') || ''),
  };
}

async function checkDynamicValidation(target, opts, report) {
  const foreignOrigin = 'https://ishastra-cors-check.invalid';
  const { res, url } = await openTarget(target, opts, { headers: { Origin: foreignOrigin } });
  const cors = readCors(res);
  const corsFinding = (finding) => report({ category: 'cors', cwe: 'CWE-942', ...finding });
  if (cors.origin === foreignOrigin) {
    corsFinding({
      title: cors.credentials ? 'Arbitrary CORS Origin Reflection With Credentials' : 'Arbitrary CORS Origin Reflection',
      severity: cors.credentials ? 'high' : 'medium',
      evidence: `Sending Origin: ${foreignOrigin} returned Access-Control-Allow-Origin: ${cors.origin}${cors.credentials ? ' with Access-Control-Allow-Credentials: true' : ''}.`,
      remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and avoid reflecting arbitrary Origin headers.',
    });
  } else if (cors.origin === '*' && cors.credentials) {
    corsFinding({
      title: 'Overly Permissive Wildcard CORS With Credentials Header',
      severity: 'medium',
      evidence: 'Response returned Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.',
      remediation: 'Remove wildcard CORS on credentialed endpoints and specify explicit allowed origins.',
    });
  }

  const nullOrigin = await get(url.href, opts, { headers: { Origin: 'null' } });
  const nullCors = readCors(nullOrigin);
  if (nullCors.origin === 'null') {
    corsFinding({
      title: nullCors.credentials ? 'CORS Trusts Null Origin With Credentials' : 'CORS Trusts Null Origin',
      severity: nullCors.credentials ? 'high' : 'medium',
      evidence: `Sending Origin: null returned Access-Control-Allow-Origin: null${nullCors.credentials ? ' with Access-Control-Allow-Credentials: true' : ''}. Sandboxed iframes and local files send a null Origin.`,
      remediation: 'Never allowlist the null origin. Use an explicit list of trusted HTTPS origins.',
    });
  }

  const cookies = res.headers.getSetCookie();
  for (const cookie of cookies.slice(0, 10)) {
    const [pair, ...attributes] = cookie.split(';');
    const name = pair.split('=')[0].trim() || 'cookie';
    const present = attributes.map((attribute) => attribute.split('=')[0].trim().toLowerCase());
    const missing = [...(url.protocol === 'https:' ? ['Secure'] : []), 'HttpOnly', 'SameSite'].filter((flag) => !present.includes(flag.toLowerCase()));
    if (!missing.length) continue;
    report({
      title: `Cookie Missing Security Attribute(s): ${name}`,
      severity: missing.includes('Secure') || missing.includes('HttpOnly') ? 'low' : 'info',
      category: 'cookies',
      cwe: 'CWE-614',
      evidence: `Set-Cookie header for "${name}" is missing: ${missing.join(', ')}.`,
      remediation: 'Mark session/sensitive cookies with Secure, HttpOnly, and an appropriate SameSite policy.',
    });
  }

  const canary = `ishastra"${crypto.randomBytes(4).toString('hex')}`;
  const search = new URL(url);
  search.searchParams.set('q', canary);
  const reflected = await get(search.href, opts, { followRedirects: true });
  if (reflected.status === 200 && typeOf(reflected).includes('text/html') && reflected.body.includes(canary)) {
    report({
      title: 'Unencoded Query Parameter Reflected in HTML Response',
      severity: 'medium',
      category: 'xss-hygiene',
      cwe: 'CWE-79',
      confidence: 'medium',
      evidence: `A harmless test value containing a quote was reflected unescaped in the text/html response at ${url.origin}${url.pathname}.`,
      remediation: 'Apply context-aware HTML output encoding to all user-controlled values rendered into HTML and enforce a strict Content-Security-Policy.',
    });
  }
  const problems = [nullOrigin, reflected].filter((r) => !isUsable(r)).map(problemOf);
  return conclude(3, problems, `Checked CORS rules, ${cookies.length} cookie(s) and output encoding with harmless values.`);
}

const SECRET_PATTERNS = [
  { label: 'Stripe live secret key', severity: 'critical', test: /sk_live_[0-9A-Za-z]{16,}/ },
  { label: 'Stripe live restricted key', severity: 'critical', test: /rk_live_[0-9A-Za-z]{16,}/ },
  { label: 'Stripe test secret key', severity: 'medium', test: /sk_test_[0-9A-Za-z_]{16,}/ },
  { label: 'private key', severity: 'critical', test: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/ },
  { label: 'AWS access key', severity: 'high', test: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: 'GitHub token', severity: 'high', test: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { label: 'Slack token', severity: 'high', test: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
];

async function checkSecrets(target, opts, report) {
  const { res: root, url } = await openTarget(target, opts);
  const scripts = [];
  for (const [, src] of root.body.matchAll(/\bsrc=["']([^"'#\s]+)["']/gi)) {
    if (!URL.canParse(src, url.href)) continue;
    const link = new URL(src, url.href);
    if (link.origin === url.origin && /\.m?js(?:\?|$)/i.test(link.pathname + link.search)) scripts.push(link.href);
  }
  const earlier = opts.revisit.map((place) => place.url).filter((link) => link !== url.href);
  const unique = [...new Set([...earlier, ...[...new Set(scripts)].slice(0, 12)])];
  const pages = [[url.href, root]];
  const problems = [];
  let fetched = 0;
  for (const link of unique) {
    const res = await runSafeHttpGet(link, { timeoutMs: 5000, maxBytes: 1_000_000, ...opts, followRedirects: true });
    if (res.blocked && !earlier.includes(link)) continue;
    if (isUsable(res)) {
      pages.push([link, res]);
      fetched += 1;
    } else {
      problems.push(problemOf(res));
    }
  }
  let found = 0;
  for (const [place, res] of pages) {
    const content = place === url.href
      ? `${[...res.headers].map(([name, value]) => `${name}: ${value}`).join('\n')}\n${res.body}`
      : res.body;
    for (const pattern of SECRET_PATTERNS) {
      if (!pattern.test.test(content)) continue;
      found += 1;
      report({
        title: `Public Script Contains ${pattern.label} (${place === url.href ? 'page' : 'script'})`,
        severity: pattern.severity,
        category: 'secrets',
        cwe: 'CWE-798',
        verification: 'live_scanner',
        confidence: 'high',
        evidence: `The pattern of a ${pattern.label} was found in a public response from ${place}. The value is not stored here.`,
        remediation: 'Remove the secret from public HTML and JavaScript and rotate it now. Keep payment and server secrets on the server only.',
      });
    }
  }
  return conclude(1 + unique.length, problems, `Checked the page and ${fetched} linked same-origin script(s) for public secrets; ${found} secret pattern(s) found.`);
}

const GRAPHQL_PATHS = ['/graphql', '/graphiql', '/api/graphql', '/v1/graphql'];
const GRAPHQL_PROBE = JSON.stringify({ query: '{ __schema { queryType { name } types { name } } }' });

async function checkGraphQL(target, opts, report) {
  requirePostApproval('The GraphQL check', opts);
  const { url: { origin } } = await openTarget(target, opts);
  const probeHeaders = { 'Content-Type': 'application/json' };
  const problems = [];
  let found = 0;
  let responded = 0;
  for (const path of GRAPHQL_PATHS) {
    const res = await runSafeHttpPost(`${origin}${path}`, {
      timeoutMs: 5000, maxBytes: 262_144, ...opts, probeHeaders, body: GRAPHQL_PROBE,
    });
    if (res.blocked) throw new Stopped('blocked', res.reason);
    if (!isUsable(res)) {
      problems.push(problemOf(res));
      continue;
    }
    responded += 1;
    if (res.status !== 200) continue;
    let body;
    try {
      body = JSON.parse(res.body);
    } catch {
      continue;
    }
    const types = body?.data?.__schema?.types;
    if (!Array.isArray(types) || !types.length) continue;
    found += 1;
    report({
      title: `GraphQL Introspection Enabled (${path})`,
      severity: 'low',
      category: 'api',
      cwe: 'CWE-200',
      confidence: 'high',
      evidence: `A read-only introspection query to POST ${origin}${path} returned the schema with ${types.length} type(s).`,
      remediation: 'Disable GraphQL introspection in production or allow it only for trusted clients, and keep query depth and cost limits on.',
    });
  }
  const detail = found
    ? `GraphQL introspection is enabled at ${found} endpoint(s).`
    : `Checked ${GRAPHQL_PATHS.length} common GraphQL paths with a read-only introspection query; no enabled introspection found (${responded} answered).`;
  return conclude(GRAPHQL_PATHS.length, problems, detail);
}

async function checkMobileWellKnown(target, opts, report) {
  const { url: { origin } } = await openTarget(target, opts);
  const probes = [
    { path: '/.well-known/assetlinks.json', label: 'Android App Links (assetlinks.json)' },
    { path: '/.well-known/apple-app-site-association', label: 'iOS Universal Links (apple-app-site-association)' },
  ];
  let present = 0;
  const problems = await probePaths(origin, probes, opts, (probe, res) => {
    if (res.status !== 200 || isHtml(res)) return;
    present += 1;
    const add = (finding) => report({ category: 'mobile', ...finding });
    let content;
    try {
      content = JSON.parse(res.body);
    } catch {
      add({
        title: `Malformed ${probe.label}`,
        severity: 'low',
        cwe: 'CWE-16',
        evidence: `GET ${origin}${probe.path} returned HTTP 200 but the body is not valid JSON.`,
        remediation: 'Serve valid JSON with Content-Type: application/json over HTTPS.',
      });
      return;
    }
    if (!origin.startsWith('https://')) {
      add({
        title: `${probe.label} Served Over Plaintext HTTP`,
        severity: 'medium',
        cwe: 'CWE-319',
        evidence: `GET ${origin}${probe.path} succeeded over HTTP instead of HTTPS.`,
        remediation: 'Serve mobile deep-link association files exclusively over HTTPS without redirects.',
      });
    } else if (probe.path.includes('assetlinks') && Array.isArray(content) && content.some((entry) => !entry?.target?.sha256_cert_fingerprints?.length)) {
      add({
        title: 'Android App Links Entry Missing SHA-256 Certificate Fingerprint',
        severity: 'low',
        cwe: 'CWE-295',
        confidence: 'medium',
        evidence: `One or more entries in ${probe.path} omit sha256_cert_fingerprints.`,
        remediation: 'Pin the exact release signing SHA-256 certificate fingerprints for every authorized Android package.',
      });
    }
  });
  return conclude(probes.length, problems, `Checked ${probes.length} mobile deep-link files (${present} present). The review of the APK/IPA itself remains manual.`);
}

async function checkJwt(target, opts, report, _budgetMs) {
  const { res } = await openTarget(target, opts);
  const haystack = `${[...res.headers].map(([k, v]) => `${k}: ${v}`).join('\n')}\n${res.body || ''}`;
  const findings = analyzeJwts(haystack);
  findings.forEach((f) => report(f));
  const n = (haystack.match(JWT_RE) || []).length;
  if (!n) return { state: 'ok', detail: 'No JSON Web Token was present in the response.' };
  return { state: 'ok', detail: `Found ${n} JWT-shaped token${n === 1 ? '' : 's'} in the response; reported ${findings.length} weakness${findings.length === 1 ? '' : 'es'}.` };
}

async function checkSecurityTxt(target, opts, report, _budgetMs) {
  const { url } = await openTarget(target, opts);
  async function probe(path) {
    let res;
    try { res = await get(`${url.origin}${path}`, opts, { followRedirects: true }); }
    catch (e) { if (e instanceof Stopped) return { unknown: e.message || e.state }; throw e; }
    const body = (res.body || '').replace(/^\uFEFF/, '');
    if (res.status === 200 && isUsable(res) && !isHtml(res) && /^(?:contact|expires):/im.test(body)) return { body };
    if (isUsable(res) || res.status === 404) return { absent: true };
    return { unknown: problemOf(res) };
  }
  const wk = await probe('/.well-known/security.txt');
  const legacy = wk.body ? null : await probe('/security.txt');
  const body = wk.body ?? legacy?.body ?? null;
  if (body) {
    const issues = analyzeSecurityTxt(body);
    issues.forEach((f) => report(f));
    return { state: 'ok', detail: issues.length ? `A security.txt is published but has ${issues.length} disclosure-hygiene issue${issues.length === 1 ? '' : 's'}.` : 'A security.txt disclosure contact is published.' };
  }
  if (wk.absent) {
    analyzeSecurityTxt(null).forEach((f) => report(f));
    return { state: 'ok', detail: 'No security.txt was published at the well-known or legacy location.' };
  }
  throw new Stopped('unreachable', `security.txt could not be checked (${[wk.unknown, legacy?.unknown].filter(Boolean).join('; ')}).`);
}


async function resolveTarget(target, opts) {
  const resolved = await resolvePublicTarget(target, opts);
  if (!resolved.ok) throw new Stopped(resolved.blocked ? 'blocked' : 'unreachable', resolved.reason);
  const { port, protocol } = new URL(resolved.url);
  return { ...resolved, port: Number(port) || (protocol === 'https:' ? 443 : 80) };
}

async function checkTcp(target, opts, report) {
  const { hostname, port, ips } = await resolveTarget(target, opts);
  const { state, banner } = await new Promise((resolve, reject) => {
    const socket = net.connect({ host: hostname, port, ...pinnedTo(ips, 3000), signal: opts.signal });
    const finish = (result, data = '') => {
      clearTimeout(timer);
      socket.destroy();
      resolve({ state: result, banner: String(data).slice(0, 120).replace(/[^\x20-\x7e]/g, ' ').trim() });
    };
    let timer = setTimeout(finish, 3000, 'timeout');
    socket.once('connect', () => {
      clearTimeout(timer);
      timer = setTimeout(finish, 3000, 'open');
      socket.once('data', (data) => finish('open', data));
      socket.once('end', () => finish('open'));
    });
    socket.once('error', (err) => {
      if ([err, ...(err.errors ?? [])].some(({ code }) => code === 'ECONNREFUSED')) return finish('closed');
      clearTimeout(timer);
      return reject(String(err.code).startsWith('SCOPE_GATE_') ? err : new Stopped('unreachable', `Could not connect to ${hostname}:${port} (${err.code || err.message}).`));
    });
  });
  const place = `TCP port ${port} on ${hostname}`;
  if (state === 'timeout') throw new Stopped('timeout', `${place} did not answer within 3 seconds: it is filtered or the host is down.`);
  if (state === 'closed') return { state: 'ok', detail: `${place} is closed.` };
  if (banner) {
    report({
      title: 'TCP Service Banner Disclosure',
      severity: 'low',
      category: 'network',
      cwe: 'CWE-200',
      evidence: `TCP connect to ${hostname}:${port} returned banner: ${banner}`,
      remediation: 'Limit or obfuscate service banners where possible and restrict the port to intended clients.',
    });
  }
  return { state: 'ok', detail: `${place} is open${banner ? ' and returned a banner' : ''}.` };
}


const VERSION_ARGS = {
  nmap: ['--version'],
  nuclei: ['-version', '-disable-update-check'],
  nikto: ['-Version'],
  sqlmap: ['--version'],
};
const MAX_FINDINGS_PER_TOOL = 200;
const binaryCache = new Map();

const scannerEnv = () => Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(?:ISHASTRA|SQL)_/.test(name)));

function runBinary(binary, args, timeoutMs, extraEnv = {}, signal = undefined) {
  return new Promise((resolve) => {
    const child = execFile(binary, args, {
      timeout: timeoutMs,
      maxBuffer: 2 * 1024 * 1024,
      windowsHide: true,
      signal,
      env: { ...scannerEnv(), NO_COLOR: '1', ...extraEnv },
    }, (error, stdout, stderr) => {
      resolve({ error, stdout, stderr, timedOut: Boolean(error?.killed && !signal?.aborted) });
    });
    child.stdin?.end();
  });
}

function isBinaryAvailable(binary, opts) {
  if (opts.isBinaryAvailable) return opts.isBinaryAvailable(binary);
  if (!['1', 'true', 'on', 'yes', 'nuclei'].includes(String(process.env.ISHASTRA_EXTERNAL_SCANNERS ?? '').trim().toLowerCase())) return false;
  if (!binaryCache.has(binary)) {
    binaryCache.set(binary, runBinary(binary, VERSION_ARGS[binary], 5000)
      .then(({ error, stdout, stderr }) => !error || (error.code !== 'ENOENT' && `${stdout}${stderr}`.trim().length > 0)));
  }
  return binaryCache.get(binary);
}

async function runExternal(binary, target, opts, budgetMs, argsFor) {
  const resolved = await resolveTarget(target, opts);
  if (!(await isBinaryAvailable(binary, opts))) {
    throw new Stopped('unavailable', `${binary} binary is not installed or external scanners are disabled.`);
  }
  const visit = () => openTarget(target, opts, { followRedirects: false });
  const before = binary === 'nmap' ? null : await visit();
  const secure = resolved.url.startsWith('https:');
  const given = new URL(resolved.url);
  if (opts.scopeDoc && secure) Object.assign(given, { protocol: 'http:', port: resolved.port });
  const proxy = opts.scopeDoc ? await createScopedEgressProxy({ ...opts, tlsPort: secure && resolved.port, site: given.href }) : null;
  const proxyVariables = proxy ? ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'].flatMap((name) => [[name, proxy.url], [name.toLowerCase(), proxy.url]]) : [];
  try {
    const env = { ...Object.fromEntries(proxyVariables), NO_PROXY: '', no_proxy: '' };
    const { error, stdout: output, stderr, timedOut } = await (opts.runBinary ?? runBinary)(binary, argsFor({ ...resolved, url: given.href }, proxy?.url), budgetMs, env, opts.signal);
    const stdout = output.replaceAll(given.origin, new URL(resolved.url).origin);
    if (error && !stdout.trim()) {
      const reason = stderr.trim().split('\n').at(-1).replace(/[^\x20-\x7e]/g, '').slice(0, 200);
      throw new Stopped(timedOut ? 'timeout' : 'error', `${binary} failed (${timedOut ? 'time limit reached' : error.code || error.message})${reason && `: ${reason}`}`);
    }
    const { requests, lost } = proxy?.traffic ?? { requests: 0, lost: 0 };
    const after = before && await visit().catch((err) => err);
    let gap = '';
    if (error) gap = `${binary} ended early (${error.signal ?? error.code ?? error.message}).`;
    else if (after instanceof Error) gap = `After the scan: ${after.message}`;
    else if (before && after.res.status !== before.res.status) gap = `After the scan the site answered HTTP ${after.res.status} instead of HTTP ${before.res.status}.`;
    else if (before && lost > requests / 10) gap = `${lost} of ${requests} requests got no usable answer.`;
    const end = (detail, { stopped = timedOut, missing = '' } = {}) => {
      gap ||= missing;
      if (stopped) return { state: 'timeout', detail: `${detail} It was stopped before it finished, so the result is incomplete.` };
      return gap ? { state: 'incomplete', detail: `${detail} ${gap} The result is incomplete.` } : { state: 'ok', detail };
    };
    return { resolved, stdout, end };
  } finally {
    await proxy?.close();
  }
}

const describeCount = (count, noun) => [
  `${count} ${noun}${count > MAX_FINDINGS_PER_TOOL ? `; the first ${MAX_FINDINGS_PER_TOOL} are listed` : ''}.`,
  count > MAX_FINDINGS_PER_TOOL ? 'Some results are not listed.' : '',
];

const siteOf = ({ url }) => new URL('/', url).href;

function requirePostApproval(binary, { scopeDoc }) {
  if (scopeDoc?.methods && !scopeDoc.methods.includes('POST')) {
    throw new Stopped('skipped', `${binary} also sends POST requests, but the customer's approval covers only ${scopeDoc.methods.join(', ')}.`);
  }
}

async function checkNmap(target, opts, report, budgetMs) {
  const { resolved: { port, hostname }, stdout, end } = await runExternal('nmap', target, opts, budgetMs, (to) => [
    '-n', '-Pn', '-sT', '-sV', '-T3', '--version-light', ...(net.isIPv6(to.ips[0]) ? ['-6'] : []), '-p', String(to.port), '-oX', '-', to.ips[0],
  ]);
  const [, state] = /<port[^>]*portid="\d+"[^>]*>\s*<state state="([^"]*)"/.exec(stdout) ?? [];
  if (state === 'closed') return end(`nmap completed: TCP port ${port} is closed.`);
  if (state !== 'open') throw new Stopped('unreachable', `nmap got no answer from TCP port ${port} (${state ?? 'no result'}).`);
  const [, service, product, version] = /<service name="([^"]*)"[^>]*? product="([^"]*)"(?: version="([^"]*)")?/.exec(stdout) ?? [];
  if (product) {
    report({
      title: 'Service Version Disclosure (nmap)',
      severity: 'info',
      category: 'network',
      cwe: 'CWE-200',
      verification: 'external_nmap',
      evidence: `The service on TCP port ${port} names itself: ${service}, ${[product, version].filter(Boolean).join(' ')}.`,
      remediation: 'Keep the service up to date and hide version details where feasible.',
    });
  }
  return end(`nmap confirmed TCP port ${port} open on ${hostname}.`, { missing: stdout.includes('name="tcpwrapped"') ? 'The server hung up before it told which service it runs.' : '' });
}

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

async function checkNuclei(target, opts, report, budgetMs) {
  requirePostApproval('nuclei', opts);
  const { resolved, stdout, end } = await runExternal('nuclei', target, opts, budgetMs, (to, proxy) => [
    '-u', siteOf(to), '-dr', ...(proxy ? ['-proxy', proxy] : []),
    '-jsonl', '-omit-raw', '-omit-template', '-silent', '-no-color', '-no-interactsh', '-disable-update-check',
    '-pt', 'http',
    '-t', 'http/cves/,http/vulnerabilities/,http/exposures/,http/misconfiguration/,http/takeovers/', '-s', 'low,medium,high,critical',
    '-rl', '50', '-timeout', '5', '-retries', '0', '-etags', 'dos,fuzz,bruteforce,intrusive,headless',
  ]);
  const matches = [];
  for (const line of stdout.split('\n')) {
    try {
      const match = JSON.parse(line);
      if (match?.info || match?.['template-id']) matches.push(match);
    } catch {
    }
  }
  for (const match of matches.slice(0, MAX_FINDINGS_PER_TOOL)) {
    const severity = String(match.info?.severity).toLowerCase();
    report({
      title: `Nuclei: ${match.info?.name || match['template-id']}`,
      severity: SEVERITIES.includes(severity) ? severity : 'info',
      category: 'nuclei',
      cwe: match.info?.classification?.['cwe-id']?.[0] || 'CWE-200',
      verification: 'external_nuclei',
      evidence: `Template ${match['template-id'] || 'unknown'} matched ${match['matched-at'] || resolved.url}.`,
      remediation: match.info?.remediation || match.info?.description || 'Review the matched template and remediate the reported issue.',
    });
  }
  const [count, missing] = describeCount(matches.length, 'match(es)');
  return end(`nuclei completed with ${count}`, { missing });
}

async function withoutCatchAll(items, { url }, opts, budgetMs) {
  const { origin } = new URL(url);
  const signal = AbortSignal.any([AbortSignal.timeout(budgetMs), ...(opts.signal ? [opts.signal] : [])]);
  const ask = (pathname) => runSafeHttpGet(origin + pathname, { timeoutMs: 5000, maxBytes: 65_536, ...opts, signal });
  const unknown = await ask(`/${crypto.randomUUID()}`);
  if (unknown.status !== 200) return items;
  const kept = [];
  for (const item of items) {
    const [, pathname = '/'] = /^(\/\S*): /.exec(item) ?? [];
    const comparable = pathname !== '/' && URL.canParse(origin + pathname) && new URL(origin + pathname).href === origin + pathname;
    const page = comparable ? await ask(pathname) : null;
    if (page?.status !== 200 || page.body !== unknown.body) kept.push(item);
  }
  return kept;
}

async function checkNikto(target, opts, report, budgetMs) {
  requirePostApproval('nikto', opts);
  const compareMs = 30_000;
  const scanMs = budgetMs - compareMs;
  const { resolved, stdout, end } = await runExternal('nikto', target, opts, scanMs + 5000, (to, proxy) => [
    '-host', siteOf(to), ...(proxy ? ['-useproxy', proxy, '-nossl'] : []), '-nointeractive', '-maxtime', `${Math.floor(scanMs / 1000)}s`, '-Tuning', '123b',
  ]);
  const failure = /^\+ (?:\[FAIL\]|ERROR:) (?!Host maximum execution time)(.*)/m.exec(stdout) ?? /^\+ (No web server found.*)/m.exec(stdout);
  if (failure) throw new Stopped('error', `nikto failed: ${failure[1].slice(0, 200)}`);
  const about = /^(Target |Proxy:|SSL Info:|Platform:|Start Time|End Time|Server:|No CGI Directories|ERROR:|Scan terminated|\d+ (host\(s\)|requests))/i;
  const listed = stdout.split('\n').map((line) => /^\s*\+\s*(?:\[\d+\] )?(.*\S)/.exec(line)?.[1]).filter((text) => text && !about.test(text) && !text.includes('x-ishastra-scope-block'));
  const items = await withoutCatchAll(listed, resolved, opts, compareMs);
  for (const text of items.slice(0, MAX_FINDINGS_PER_TOOL)) {
    report({
      title: `Nikto: ${text.slice(0, 80)}`,
      severity: /(vulnerable|injection|xss|sql|command|traversal|disclosure|remote|arbitrary)/i.test(text) ? 'medium' : 'low',
      category: 'nikto',
      cwe: 'CWE-200',
      verification: 'external_nikto',
      evidence: `Nikto result: ${text.slice(0, 280)}`,
      remediation: 'Review the reported path/configuration and harden the web server accordingly.',
    });
  }
  const [count, missing] = describeCount(items.length, 'item(s)');
  return end(`nikto completed with ${count}`, { stopped: /maximum execution time/.test(stdout) || undefined, missing });
}

async function checkSqlmap(target, opts, report, budgetMs) {
  if (!new URL(target).search) return { state: 'skipped', detail: 'Nothing was tested for SQL injection: the target URL has no query parameters.' };
  requirePostApproval('sqlmap', opts);
  const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-sqlmap-'));
  try {
    const { resolved, stdout, end } = await runExternal('sqlmap', target, opts, budgetMs, (to, proxy) => [
      '-u', to.url, '--ignore-redirects', ...(proxy ? ['--proxy', proxy] : []),
      '--batch', '--level=1', '--risk=1', '--threads=1', '--timeout=10', '--retries=0', '--crawl=0', '--output-dir', outputDir,
    ]);
    const parameters = [...new Set([...stdout.matchAll(/^Parameter:\s*([^\s(]+)/gm)].map(([, name]) => name))];
    if (!parameters.length && !/injectable/.test(stdout)) throw new Stopped('error', 'sqlmap ended without a result.');
    if (!parameters.length) return end('sqlmap found no injectable parameter at level 1 / risk 1.');
    const { origin, pathname } = new URL(resolved.url);
    report({
      title: 'SQL Injection Suspected (sqlmap)',
      severity: 'high',
      category: 'injection',
      cwe: 'CWE-89',
      verification: 'external_sqlmap',
      evidence: `sqlmap reported an injectable parameter on ${origin}${pathname} (${parameters.join(', ')}).`,
      remediation: 'Use parameterized queries and validate all user input; retest after fixing.',
    });
    return end('sqlmap reported a possible SQL injection parameter (level 1, risk 1).');
  } finally {
    fs.rmSync(outputDir, { recursive: true, force: true });
  }
}


// Active injection probe: non-destructive, scope-gated checks against parameters and
// GET forms discovered on the target page. Every request still flows through
// runSafeHttpGet, so the scope gate and SSRF guard decide whether any address is
// contacted at all. Payloads are deliberately benign: a lone quote to surface a
// database error, an unexecuted angle-bracket marker to detect unencoded reflection,
// and a request for a well-known read-only system file to detect path traversal.
// Nothing is written, no data is extracted, and no time-based or boolean data-exfil
// payloads are sent.
const ACTIVE_PROBE_PARAM_LIMIT = 15;
const ACTIVE_PROBE_PARALLEL = 3;

const SQL_ERROR_SIGNATURES = [
  /you have an error in your SQL syntax/i,
  /warning:\s*mysqli?_/i,
  /valid MySQL result/i,
  /MySqlException/i,
  /PostgreSQL.*ERROR/i,
  /pg_query\(\)/i,
  /unterminated quoted string at or near/i,
  /SQLite\/JDBCDriver/i,
  /SQLiteException/i,
  /sqlite3\.OperationalError/i,
  /SQLITE_ERROR/,
  /System\.Data\.SQLClient\.SqlException/i,
  /Unclosed quotation mark after the character string/i,
  /ORA-0\d{4}/i,
  /quoted string not properly terminated/i,
  /org\.hibernate\.exception/i,
  /com\.microsoft\.sqlserver\.jdbc/i,
];

const matchSqlError = (body) => SQL_ERROR_SIGNATURES.find((re) => re.test(body)) ?? null;

const LDAP_ERROR_SIGNATURES = [
  /javax\.naming\.(?:directory|NamingException|InvalidName)/i,
  /LDAPException/i,
  /com\.sun\.jndi\.ldap/i,
  /Invalid DN syntax/i,
  /ldap_(?:search|bind|modify)\(\)/i,
  /Protocol error.*lber/i,
  /supplied argument is not a valid ldap/i,
];
const matchLdapError = (body) => LDAP_ERROR_SIGNATURES.find((re) => re.test(body)) ?? null;
const looksLikeEtcPasswd = (body) => /(?:^|\n)root:.*:0:0:/.test(body);
const looksLikeWinIni = (body) => /\[(?:extensions|fonts)\]/i.test(body) || /for 16-bit app support/i.test(body);
const showsSystemFile = (body) => looksLikeEtcPasswd(body) || looksLikeWinIni(body);

// An attack often makes an application answer HTTP 500, so that counts as its answer. 429 or 503 do not.
const isAnswer = (res) => isUsable(res) || (res.ok && res.status === 500 && !detectAntiBotChallenge(res));

// Values in a link can be passwords or tokens, so evidence repeats only short ones.
const HIDDEN = 'value-not-stored';
function describePlace(base, param) {
  const place = new URL(base);
  place.hash = '';
  place.searchParams.delete(param);
  for (const [name, value] of [...place.searchParams]) if (value.length >= 8) place.searchParams.set(name, HIDDEN);
  return place.href;
}

function discoverProbeTargets(body, pageUrl) {
  const targets = [];
  const push = (base, param) => {
    if (base.origin === pageUrl.origin && param) targets.push({ base, param });
  };
  for (const link of [pageUrl, ...readLinks(body, pageUrl, 'href|action|src')]) {
    for (const name of link.searchParams.keys()) push(new URL(link), name);
  }
  // Parameters referenced only from inline scripts or endpoint URLs (common in
  // single-page apps and API clients), which attribute parsing alone misses.
  for (const [, cand] of body.replaceAll('&amp;', '&').matchAll(/["'`]((?:https?:\/\/[^"'`\s<>]+|\/[^"'`\s<>]*)\?[^"'`\s<>]+)["'`]/gi)) {
    if (!URL.canParse(cand, pageUrl.href)) continue;
    const u = new URL(cand, pageUrl.href);
    for (const name of u.searchParams.keys()) push(new URL(u), name);
  }
  for (const [, formTag, inner] of body.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    if (/\bmethod\s*=\s*["']?\s*post\b/i.test(formTag)) continue; // GET forms only, to stay non-destructive
    const action = /\baction\s*=\s*["']([^"']*)["']/i.exec(formTag)?.[1] ?? pageUrl.href;
    if (!URL.canParse(action, pageUrl.href)) continue;
    const base = new URL(action, pageUrl.href);
    for (const [, name] of inner.matchAll(/<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']([^"'\s]+)["']/gi)) push(new URL(base), name);
  }
  return targets;
}

async function checkActiveProbe(target, opts, report) {
  const { res: root, url } = await openTarget(target, opts);
  const keyOf = ({ base, param }) => `${base.origin}${base.pathname}|${param}`;
  const linked = new Map();
  for (const t of discoverProbeTargets(root.body, url)) {
    if (!linked.has(keyOf(t))) linked.set(keyOf(t), t);
  }
  const earlier = new Map();
  for (const { url: place, param, status } of opts.revisit) {
    const t = { base: new URL(place), param, status };
    earlier.set(keyOf(t), { ...t, ...linked.get(keyOf(t)) });
  }
  const all = [...earlier.values(), ...[...linked].filter(([key]) => !earlier.has(key)).map(([, t]) => t)];
  const params = all.slice(0, Math.max(ACTIVE_PROBE_PARAM_LIMIT, earlier.size));
  if (!params.length) return { state: 'ok', detail: 'No injectable query parameters or GET forms were found to probe.' };

  const problems = [];
  let findingCount = 0;
  const testParam = async ({ base, param, status }) => {
    if (base.search.includes(HIDDEN)) { problems.push(`no link leads to ${base.pathname} any more`); return; }
    let problem = null;
    const probe = async (value) => {
      const u = new URL(base);
      u.searchParams.set(param, value);
      const res = await get(u.href, withSafeSignIn(u, opts), { followRedirects: false }).catch((err) => ({ ok: false, reason: err.message }));
      if (!isAnswer(res)) problem ??= problemOf(res);
      return res;
    };
    const benign = `ishastra${crypto.randomBytes(3).toString('hex')}`;
    const baseline = await probe(benign);
    if (!isUsable(baseline)) { problems.push(problemOf(baseline)); return; }
    const where = `${describePlace(base, param)} (HTTP ${baseline.status})`;
    const isGone = [404, 410].includes(baseline.status);
    if (status && baseline.status !== status && !isGone) problem = `HTTP ${baseline.status} instead of HTTP ${status} at ${base.pathname}`;

    const quoted = await probe(`${benign}'"`);
    if (isAnswer(quoted)) {
      const sig = matchSqlError(quoted.body);
      if (sig && !matchSqlError(baseline.body)) {
        findingCount += 1;
        report({
          title: `Error-Based SQL Injection Indicator (${param})`,
          severity: 'high',
          category: 'injection',
          cwe: 'CWE-89',
          confidence: 'medium',
          evidence: `Adding a quote to "${param}" at ${where} produced a database error that a benign value did not. No data-extraction, boolean or time-based payload was sent.`,
          remediation: 'Use parameterized queries or prepared statements, and validate input. Never build SQL by string concatenation. Retest after fixing.',
        });
      }
    }

    const canary = `IAx${crypto.randomBytes(4).toString('hex')}`;
    const marker = `${canary}<svg/ishastra>`;
    const xss = await probe(marker);
    if (isAnswer(xss) && typeOf(xss).includes('text/html') && xss.body.includes(marker)) {
      findingCount += 1;
      report({
        title: `Reflected Cross-Site Scripting (${param})`,
        severity: 'high',
        category: 'xss',
        cwe: 'CWE-79',
        confidence: 'medium',
        evidence: `A harmless marker containing an unencoded "<" was reflected verbatim into the text/html response for "${param}" at ${where}. No script executed; the marker is inert.`,
        remediation: 'Apply context-aware output encoding to every user-controlled value rendered into HTML, and set a strict Content-Security-Policy.',
      });
    }

    const traversal = await probe('../../../../../../../../etc/passwd');
    if (isAnswer(traversal) && showsSystemFile(traversal.body) && !showsSystemFile(baseline.body)) {
      findingCount += 1;
      report({
        title: `Path Traversal / Local File Disclosure (${param})`,
        severity: 'high',
        category: 'path-traversal',
        cwe: 'CWE-22',
        confidence: 'high',
        evidence: `A parent-directory sequence in "${param}" at ${where} returned the contents of a well-known system file. The probe only read one standard file; nothing was written or changed.`,
        remediation: 'Canonicalize and validate file paths, reject parent-directory sequences, and serve only from an allowlisted base directory.',
      });
    }

    // A computed-value marker: two random numbers whose product is unlikely to
    // appear by chance. Detection requires the product to show up only after the
    // injection, never in the benign baseline, so false positives stay low.
    const a = 100 + crypto.randomInt(899);
    const b = 100 + crypto.randomInt(899);
    const product = String(a * b);
    const baselineHasProduct = baseline.body.includes(product);

    // Server-side template injection: an arithmetic expression only a template
    // engine evaluates. A plain reflection echoes the braces unchanged.
    for (const expr of [`{{${a}*${b}}}`, `\${${a}*${b}}`, `#{${a}*${b}}`, `<%= ${a}*${b} %>`]) {
      const ssti = await probe(`ishastra${expr}`);
      if (isAnswer(ssti) && !baselineHasProduct && ssti.body.includes(product) && !ssti.body.includes(expr)) {
        findingCount += 1;
        report({
          title: `Server-Side Template Injection (${param})`,
          severity: 'high',
          category: 'injection',
          cwe: 'CWE-1336',
          confidence: 'medium',
          evidence: `A template expression in "${param}" at ${where} was evaluated by the server, which returned ${product} for ${a}*${b}. Only arithmetic was sent; no system access was attempted.`,
          remediation: 'Never place user input into template source. Use a sandboxed, logic-less template and pass user data only as bound variables.',
        });
        break;
      }
    }

    // OS command injection: a benign echo of a computed value behind a shell
    // separator. No destructive command, no delay, no file access.
    for (const sep of [';', '|', '&&', '`']) {
      const token = `ISHA${product}X`;
      const payload = sep === '`' ? `${benign}\`echo ISHA$((${a}*${b}))X\`` : `${benign}${sep} echo ISHA$((${a}*${b}))X`;
      const cmd = await probe(payload);
      if (isAnswer(cmd) && cmd.body.includes(token) && !baseline.body.includes(token)) {
        findingCount += 1;
        report({
          title: `OS Command Injection (${param})`,
          severity: 'critical',
          category: 'injection',
          cwe: 'CWE-78',
          confidence: 'medium',
          evidence: `A shell separator in "${param}" at ${where} made the server run a harmless echo and return its computed output (${token}). No destructive command, delay or file access was used.`,
          remediation: 'Never pass user input to a shell. Call OS APIs with an argument array, validate against an allowlist, and avoid shell interpreters.',
        });
        break;
      }
    }

    // LDAP injection: filter metacharacters that only an LDAP backend would choke on.
    const ldap = await probe(`${benign})(|(cn=*`);
    if (isAnswer(ldap)) {
      const sig = matchLdapError(ldap.body);
      if (sig && !matchLdapError(baseline.body)) {
        findingCount += 1;
        report({
          title: `LDAP Injection Indicator (${param})`,
          severity: 'high',
          category: 'injection',
          cwe: 'CWE-90',
          confidence: 'medium',
          evidence: `LDAP filter metacharacters in "${param}" at ${where} produced a directory error that a benign value did not. No directory data was enumerated.`,
          remediation: 'Escape LDAP special characters per RFC 4515 and validate input against an allowlist before building a filter or DN.',
        });
      }
    }

    // CRLF / HTTP response header injection: a benign extra header smuggled through a
    // reflected value. Detected by the header appearing in the response, never in the
    // clean baseline. The injected header is inert.
    const crlf = await probe(`${benign}\r\nX-IshAstra-Probe: ${product}`);
    const injectedHeader = crlf.headers?.get?.('x-ishastra-probe') ?? null;
    if (injectedHeader && injectedHeader.includes(product) && !baseline.headers.get('x-ishastra-probe')) {
      findingCount += 1;
      report({
        title: `CRLF / HTTP Response Header Injection (${param})`,
        severity: 'high',
        category: 'injection',
        cwe: 'CWE-113',
        confidence: 'high',
        evidence: `A carriage-return/line-feed sequence in "${param}" at ${where} added a new response header (X-IshAstra-Probe). The injected header is harmless, but the same flaw allows response splitting and header forgery.`,
        remediation: 'Strip or reject CR and LF in any user value written to a response header or redirect Location, and use a framework API that encodes headers.',
      });
    }
    if (problem) problems.push(problem);
  };
  const waiting = params.values();
  await Promise.all(Array.from({ length: ACTIVE_PROBE_PARALLEL }, async () => { for (const next of waiting) await testParam(next); }));
  const result = conclude(params.length, problems, `Probed ${params.length} parameter(s) for reflected XSS, SQL/LDAP injection, path traversal, template injection, command injection and CRLF header injection with non-destructive values; ${findingCount} issue(s) found.`);
  if (all.length === params.length) return result;
  return { state: 'incomplete', capped: result.state === 'ok', detail: `Only ${params.length} of ${all.length} parameters were tested. ${result.detail}` };
}

const CHECKS = {
  'ishastra-git-exposure': checkGitExposure,
  'ishastra-active-probe': checkActiveProbe,
  'ishastra-crawl': checkCrawl,
  'ishastra-openapi': checkOpenApi,
  'ishastra-jwt': checkJwt,
  'ishastra-security-txt': checkSecurityTxt,
  'ishastra-authz': checkAuthzDifferential,
  'ishastra-ssrf-oob': checkSsrfSurface,
  'ishastra-dynamic-validation': checkDynamicValidation,
  'ishastra-graphql': checkGraphQL,
  'ishastra-secrets': checkSecrets,
  'ishastra-mobile': checkMobileWellKnown,
  'ishastra-cloud-config': checkCloudConfig,
  'ishastra-tcp': checkTcp,
  nmap: checkNmap,
  nuclei: checkNuclei,
  nikto: checkNikto,
  sqlmap: checkSqlmap,
};

const MAX_EXTERNAL_SCANNERS = 2;
const scannersRunning = new Set();

async function takeTurn(signal) {
  const cancelled = new Promise((resolve) => { signal?.addEventListener('abort', resolve, { once: true }); });
  while (scannersRunning.size >= MAX_EXTERNAL_SCANNERS && !signal?.aborted) await Promise.race([cancelled, ...scannersRunning]);
  let end;
  const turn = new Promise((resolve) => { end = resolve; });
  scannersRunning.add(turn);
  return () => { scannersRunning.delete(turn); end(); };
}

export async function runAdapterScan(_profile, target, adapterIds, adapterList, opts = {}) {
  const runs = {};
  const findings = [];
  const report = (finding) => findings.push({ verification: 'live_scanner', confidence: 'high', ...finding });
  const gate = 'scopeDoc' in opts ? checkScopeGate(target, opts.scopeDoc) : { allowed: true };

  for (const adapterId of adapterIds.filter((id) => id !== 'ishastra-http')) {
    const meta = adapterList.find((adapter) => adapter.id === adapterId);
    const check = opts.plugins?.[adapterId] ?? CHECKS[adapterId];
    const budgetMs = (meta?.time_budget_s ?? 30) * 1000;
    const endTurn = meta?.kind === 'external' ? await takeTurn(opts.signal) : null;
    const started = Date.now();
    let blocked = null;
    let requests = 0;
    const checkOpts = {
      ...opts,
      onRequest: () => { requests += 1; },
      signInTarget: target,
      revisit: (opts.revisit ?? []).filter((place) => place.check === adapterId),
      onBlocked: (event) => { blocked ??= event; opts.onBlocked?.(event); },
      signal: meta?.kind === 'external' ? opts.signal : AbortSignal.any([AbortSignal.timeout(budgetMs), ...(opts.signal ? [opts.signal] : [])]),
    };
    let result;
    try {
      opts.signal?.throwIfAborted();
      if (!check) throw new Stopped('unavailable', meta?.detail || 'Not implemented in this build (no live check executed)');
      if (!gate.allowed) throw new Stopped('blocked', `Scope Gate blocked: ${gate.reason}`);
      if (meta?.kind === 'external' && scanIntervalMs()) throw new Stopped('unavailable', 'Not run: this scanner would ignore the pause set in ISHASTRA_SCAN_MIN_INTERVAL_MS.');
      const run = () => check(target, checkOpts, (finding) => report({ check: adapterId, ...finding }), budgetMs);
      result = await (opts.scopeDoc ? withScopedNetworkPolicy({ ...checkOpts, allowLoopback: Boolean(opts.allowLoopback) }, run) : run());
    } catch (err) {
      const refused = blocked || String(err.code).startsWith('SCOPE_GATE_');
      if (err instanceof Stopped) result = { state: err.state, detail: err.message };
      else if (refused) result = { state: 'blocked', detail: `Blocked at runtime network boundary: ${err.message}` };
      else result = { state: 'error', detail: `Check failed: ${err.message}` };
    } finally {
      endTurn?.();
    }
    if (opts.signal?.aborted && result.state !== 'blocked') result = { state: 'cancelled', detail: 'Assessment cancelled' };
    runs[adapterId] = { state: result.state, elapsed_ms: Date.now() - started, requests, detail: result.detail, ...(result.capped && { capped: true }) };
  }
  return { runs, findings };
}
