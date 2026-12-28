import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

/** Reads the scope file. file_hash lets a later start notice that the file was edited; it is null without a usable file. */
export function loadScopeFromFile(baseDir, scopeFileEnv = process.env.ISHASTRA_SCOPE_FILE) {
  const file = String(scopeFileEnv || '').trim();
  if (!file) return { source: 'none', doc: null, file_hash: null };
  const source = path.basename(file);
  try {
    const raw = fs.readFileSync(path.resolve(baseDir, file), 'utf-8');
    return { source, doc: JSON.parse(raw), file_hash: crypto.createHash('sha256').update(raw).digest('hex') };
  } catch (err) {
    console.warn(`[Scope] The scope file cannot be used, so it authorizes nothing: ${err.message}`);
    return { source, doc: null, file_hash: null };
  }
}

const hostOf = (url) => {
  try {
    return new URL(url).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  } catch {
    return '';
  }
};

/** The canonical form of a host name, *.domain or IP address; null for text that no rule can match. */
export function normalizeHostPattern(raw) {
  const text = String(raw ?? '').trim().replace(/^\[|\]$/g, '');
  if (net.isIPv6(text)) {
    const address = hostOf(`http://[${text}]`);
    const ipv4 = /^::ffff:([\da-f]+):([\da-f]+)$/.exec(address); // the same computer as the IPv4 address inside
    return ipv4 ? hostOf(`http://${Number.parseInt(ipv4[1] + ipv4[2].padStart(4, '0'), 16)}`) : address || null;
  }
  const wildcard = text.startsWith('*.') ? '*.' : '';
  const name = text.slice(wildcard.length);
  const host = /[\s/\\?#:@*%]/.test(name) ? '' : hostOf(`http://${name}`); // lower case, punycode, complete IPv4 address
  if (net.isIPv4(host)) return wildcard ? null : host;
  return /^(?!\d+\.\d+\.)(?:[\w-]+\.)*[\w-]+$/.test(host) ? wildcard + host : null; // 10.0.0.x and 10.0.0.5-20 are ranges
}

const ipv4ToInt = (ip) => ip.split('.').reduce((acc, octet) => ((acc * 256) + Number(octet)), 0) >>> 0;
const CIDR_RE = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;
// An authorizing CIDR must be at least this narrow, so a mistyped short prefix cannot authorize a huge range.
const MIN_CIDR_PREFIX = 16;

/** Canonical IPv4 CIDR (network address / prefix), e.g. 203.0.113.0/24; null for anything that is not an IPv4 CIDR. */
export function normalizeCidr(raw) {
  const m = CIDR_RE.exec(String(raw ?? '').trim());
  if (!m || !net.isIPv4(m[1]) || Number(m[2]) > 32) return null;
  const len = Number(m[2]);
  const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
  const base = (ipv4ToInt(m[1]) & mask) >>> 0;
  return `${[base >>> 24, (base >>> 16) & 255, (base >>> 8) & 255, base & 255].join('.')}/${len}`;
}

function ipInCidr(host, cidr) {
  const m = CIDR_RE.exec(cidr);
  if (!m || !net.isIPv4(host)) return false;
  const len = Number(m[2]);
  const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
  return ((ipv4ToInt(host) ^ ipv4ToInt(m[1])) & mask) === 0;
}

const patternList = (raw) => [raw ?? []].flat().map((p) => String(p ?? '').trim()).filter(Boolean);

const badRequest = (message) => Object.assign(new Error(message), { status: 400, expose: true });

/** The host patterns of a request. Refuses what no rule can match: such an exclusion would leave its host open to scans. */
export function readHostPatterns(raw, field) {
  const patterns = patternList(raw);
  const unreadable = patterns.find((p) => !normalizeHostPattern(p) && !normalizeCidr(p));
  if (unreadable) {
    throw badRequest(`${field}: '${unreadable.slice(0, 100)}' is not a host name, *.domain, IP address or CIDR range (for example app.example.com, *.example.com, 192.0.2.10 or 203.0.113.0/24)`);
  }
  if (field !== 'exclude') { // a broad exclusion is safe; a broad authorization is not
    const broad = patterns.find((p) => { const c = normalizeCidr(p); return c && Number(c.split('/')[1]) < MIN_CIDR_PREFIX; });
    if (broad) throw badRequest(`${field}: '${broad.slice(0, 100)}' is too broad; a CIDR range must be /${MIN_CIDR_PREFIX} or narrower (at most ${2 ** (32 - MIN_CIDR_PREFIX)} addresses).`);
  }
  return patterns;
}

/** The target address of a request. A password in it would be copied into jobs, the audit log, reports and exports. */
export function readTarget(raw) {
  const target = String(raw ?? '').replace(/[\t\r\n]/g, '').trim();
  if (!target) throw badRequest('Target URL is required');
  if (/^(?:[a-z][\w+.-]*:)?[\\/]*[^\\/?#]*@/i.test(target)) {
    throw badRequest('Remove the user name and password from the target address');
  }
  return /^https?:/i.test(target) && URL.canParse(target) ? new URL(target).href : target;
}

export function hostMatchesPattern(host, pattern) {
  const cidr = normalizeCidr(pattern);
  const h = normalizeHostPattern(host);
  if (cidr) return h !== null && ipInCidr(h, cidr);
  const p = normalizeHostPattern(pattern);
  if (!h || !p) return false;
  return p.startsWith('*.') ? h.endsWith(p.slice(1)) : h === p;
}

export function isLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '::ffff:127.0.0.1';
}

/** Scanning this computer itself has to be switched on, also for a host that is in scope. */
export function isLoopbackAllowed(hostname) {
  return process.env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE === '1' && isLoopbackHost(hostname);
}

// An unreadable rule excludes everything. The last part is for a *.domain on a testing permit: it would include the excluded host.
const excludes = (pattern, host) => (!normalizeHostPattern(pattern) && !normalizeCidr(pattern)) || hostMatchesPattern(host, pattern) || hostMatchesPattern(pattern, host);

/** Whether an exclusion of the scope, or of the scope that a policy narrows, names this address. */
export function isAddressExcluded(address, scopeDoc) {
  return Boolean(scopeDoc) && (patternList(scopeDoc.exclude).some((p) => excludes(p, address)) || isAddressExcluded(address, scopeDoc.parent_scope));
}

export function isHostAllowedInScope(hostname, scopeDoc) {
  if (!scopeDoc || typeof scopeDoc !== 'object') {
    return { allowed: false, reason: 'No authorized scope document is configured' };
  }
  if (scopeDoc.expires_at) {
    const expMs = Date.parse(String(scopeDoc.expires_at));
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      return { allowed: false, reason: `Authorized scope expired at ${scopeDoc.expires_at}` };
    }
  }
  const host = normalizeHostPattern(hostname);
  if (!host) {
    return { allowed: false, reason: 'Target URL has no usable host name' };
  }
  const exclusion = patternList(scopeDoc.exclude).find((pattern) => excludes(pattern, host));
  if (exclusion) {
    return {
      allowed: false,
      reason: (normalizeHostPattern(exclusion) || normalizeCidr(exclusion))
        ? `Target host ${host} is explicitly excluded by ${exclusion}`
        : `Nothing is scanned while the exclusion '${exclusion}' cannot be matched; write a host name, *.domain, IP address or CIDR range`,
    };
  }
  if (!patternList(scopeDoc.include).some((pattern) => hostMatchesPattern(host, pattern))) {
    return { allowed: false, reason: `Target host ${host} is outside authorized scope include list` };
  }
  return scopeDoc.parent_scope ? isHostAllowedInScope(host, scopeDoc.parent_scope) : { allowed: true, host };
}

export function getAllowedPorts(scopeDoc) {
  const ports = [scopeDoc?.allowed_ports ?? []].flat().map(Number);
  return ports.length ? ports : [80, 443];
}

export function checkScopeGate(targetUrl, scopeDoc) {
  let parsed;
  try {
    parsed = new URL(String(targetUrl || '').trim());
  } catch {
    return { allowed: false, reason: 'Invalid target URL' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { allowed: false, reason: `Unsupported protocol: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'The target address must not contain a user name or password' };
  }
  const hostCheck = isHostAllowedInScope(parsed.hostname, scopeDoc);
  if (!hostCheck.allowed) {
    return hostCheck;
  }
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, reason: `Invalid destination port: ${parsed.port}` };
  }
  const allowedPorts = getAllowedPorts(scopeDoc);
  if (!allowedPorts.includes(port)) {
    return { allowed: false, reason: `Port ${port} is not in allowed_ports (${allowedPorts.join(', ')})` };
  }
  return { allowed: true, host: hostCheck.host, port, protocol: parsed.protocol };
}

const normalizePatternList = (raw) => [...new Set(patternList(raw).map((p) => p.toLowerCase()))];

/**
 * Intersects an approved scope with a policy or a customer approval, which can only
 * narrow hosts, add exclusions, narrow allowed_ports, and shorten expires_at.
 */
export function narrowScopeWithPolicy(workspaceScope, policy) {
  if (!workspaceScope || typeof workspaceScope !== 'object') {
    return { ok: false, reason: 'No authorized workspace scope is configured', scopeDoc: null };
  }
  if (!policy || typeof policy !== 'object') {
    return { ok: false, reason: 'The policy no longer exists', scopeDoc: null };
  }
  if (policy.status === 'revoked') {
    return { ok: false, reason: 'Policy has been revoked', scopeDoc: null };
  }

  let wsExpMs = null;
  let wsExpIso = null;
  if (workspaceScope.expires_at) {
    wsExpMs = Date.parse(String(workspaceScope.expires_at));
    if (!Number.isFinite(wsExpMs) || wsExpMs <= Date.now()) {
      return { ok: false, reason: `Authorized workspace scope expired at ${workspaceScope.expires_at}`, scopeDoc: null };
    }
    wsExpIso = new Date(wsExpMs).toISOString();
  }

  let polExpMs = null;
  let polExpIso = null;
  if (policy.expires_at) {
    polExpMs = Date.parse(String(policy.expires_at));
    if (!Number.isFinite(polExpMs) || polExpMs <= Date.now()) {
      return { ok: false, reason: `Policy expired at ${policy.expires_at}`, scopeDoc: null };
    }
    polExpIso = new Date(polExpMs).toISOString();
  }

  const effectiveExpiresAt = wsExpMs !== null && polExpMs !== null
    ? (wsExpMs <= polExpMs ? wsExpIso : polExpIso)
    : (wsExpIso || polExpIso || null);

  const wsInclude = normalizePatternList(workspaceScope.include);
  if (wsInclude.length === 0) {
    return { ok: false, reason: 'Workspace scope has no authorized include patterns', scopeDoc: null };
  }
  const polInclude = normalizePatternList(policy.include);
  const effectiveInclude = polInclude.length > 0 ? polInclude : wsInclude;
  const effectiveExclude = normalizePatternList([workspaceScope.exclude, policy.exclude].flat());

  const wsPorts = getAllowedPorts(workspaceScope);
  const polPorts = policy.allowed_ports?.length ? getAllowedPorts(policy) : wsPorts;
  const effectivePorts = wsPorts.filter((p) => polPorts.includes(p));
  if (effectivePorts.length === 0) {
    return {
      ok: false,
      reason: `Policy allowed_ports (${polPorts.join(', ')}) do not intersect workspace allowed_ports (${wsPorts.join(', ')})`,
      scopeDoc: null,
    };
  }

  return {
    ok: true,
    scopeDoc: {
      program: workspaceScope.program,
      include: effectiveInclude,
      exclude: effectiveExclude,
      allowed_ports: effectivePorts,
      ...(effectiveExpiresAt ? { expires_at: effectiveExpiresAt } : {}),
      parent_scope: workspaceScope, // checked as well, so a policy cannot name a host the scope does not
    },
  };
}

