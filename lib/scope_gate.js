import fs from 'node:fs';
import path from 'node:path';

export function loadScopeFromFile(baseDir, scopeFileEnv = process.env.ISHASTRA_SCOPE_FILE) {
  const rawEnv = String(scopeFileEnv || '').trim();
  if (!rawEnv) {
    return { source: 'none', doc: null };
  }
  const configuredPath = path.isAbsolute(rawEnv) ? rawEnv : path.resolve(baseDir, rawEnv);
  try {
    if (!fs.existsSync(configuredPath)) {
      return { source: path.basename(configuredPath), doc: null };
    }
    const raw = fs.readFileSync(configuredPath, 'utf-8');
    const doc = JSON.parse(raw);
    return { source: path.basename(configuredPath), doc };
  } catch (err) {
    console.warn(`[IshAstra] Failed to load scope file ${configuredPath}:`, err.message);
    return { source: path.basename(configuredPath), doc: null };
  }
}

export function hostMatchesPattern(host, pattern) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  const p = String(pattern || '').toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!h || !p) return false;
  if (p.startsWith('*.')) {
    const base = p.slice(2);
    if (!base) return false;
    return h.endsWith(`.${base}`) && h !== base;
  }
  return h === p;
}

export function isLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '::ffff:127.0.0.1';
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
  const cleanHost = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleanHost) {
    return { allowed: false, reason: 'Target URL has no hostname' };
  }
  const excludes = Array.isArray(scopeDoc.exclude) ? scopeDoc.exclude : [];
  for (const pat of excludes) {
    if (hostMatchesPattern(cleanHost, pat)) {
      return { allowed: false, reason: `Target host ${cleanHost} is explicitly excluded by ${pat}` };
    }
  }
  const includes = Array.isArray(scopeDoc.include) ? scopeDoc.include : [];
  const included = includes.some((pat) => hostMatchesPattern(cleanHost, pat));
  if (!included) {
    return { allowed: false, reason: `Target host ${cleanHost} is outside authorized scope include list` };
  }
  return { allowed: true, host: cleanHost };
}

export function getAllowedPorts(scopeDoc) {
  return scopeDoc?.allowed_ports?.length ? scopeDoc.allowed_ports.map(Number) : [80, 443];
}

export function checkScopeGate(targetUrl, scopeDoc) {
  if (!scopeDoc || typeof scopeDoc !== 'object') {
    return { allowed: false, reason: 'No authorized scope document is configured' };
  }
  let parsed;
  try {
    parsed = new URL(String(targetUrl || '').trim());
  } catch {
    return { allowed: false, reason: 'Invalid target URL' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { allowed: false, reason: `Unsupported protocol: ${parsed.protocol}` };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const hostCheck = isHostAllowedInScope(hostname, scopeDoc);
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
  if (scopeDoc.parent_scope && typeof scopeDoc.parent_scope === 'object') {
    const parentGate = checkScopeGate(targetUrl, scopeDoc.parent_scope);
    if (!parentGate.allowed) {
      return { allowed: false, reason: `Workspace scope denied target: ${parentGate.reason}` };
    }
  }
  return { allowed: true, host: hostCheck.host, port, protocol: parsed.protocol };
}

function normalizePatternList(list) {
  return Array.isArray(list)
    ? Array.from(new Set(list.map((s) => String(s || '').trim().toLowerCase()).filter(Boolean)))
    : [];
}

function normalizePortsList(list, fallback) {
  if (!Array.isArray(list) || list.length === 0) return fallback;
  return Array.from(new Set(list.map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)));
}

/**
 * Intersects an approved workspace scope with a policy so the policy can only
 * narrow hosts, add exclusions, narrow allowed_ports, and shorten expires_at.
 */
export function narrowScopeWithPolicy(workspaceScope, policy) {
  if (!workspaceScope || typeof workspaceScope !== 'object') {
    return { ok: false, reason: 'No authorized workspace scope is configured', scopeDoc: null };
  }
  if (!policy || typeof policy !== 'object') {
    return { ok: false, reason: 'Invalid policy definition', scopeDoc: null };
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

  const wsExclude = normalizePatternList(workspaceScope.exclude);
  const polExclude = normalizePatternList(policy.exclude);
  const effectiveExclude = Array.from(new Set([...wsExclude, ...polExclude]));

  const wsPorts = normalizePortsList(workspaceScope.allowed_ports, [80, 443]);
  const polPorts = normalizePortsList(policy.allowed_ports, wsPorts);
  const effectivePorts = wsPorts.filter((p) => polPorts.includes(p));
  if (effectivePorts.length === 0) {
    return {
      ok: false,
      reason: `Policy allowed_ports (${polPorts.join(', ')}) do not intersect workspace allowed_ports (${wsPorts.join(', ')})`,
      scopeDoc: null,
    };
  }

  const parentScope = {
    include: wsInclude,
    exclude: wsExclude,
    allowed_ports: wsPorts,
    ...(wsExpIso ? { expires_at: wsExpIso } : {}),
  };

  return {
    ok: true,
    scopeDoc: {
      include: effectiveInclude,
      exclude: effectiveExclude,
      allowed_ports: effectivePorts,
      ...(effectiveExpiresAt ? { expires_at: effectiveExpiresAt } : {}),
      parent_scope: parentScope,
      narrowed_by_policy: policy.policy_id || null,
    },
  };
}

