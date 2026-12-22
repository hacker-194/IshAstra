import fs from 'node:fs';
import path from 'node:path';

export function loadScopeFromFile(baseDir, scopeFileEnv = process.env.ISHASTRA_SCOPE_FILE) {
  const configuredPath = scopeFileEnv
    ? path.resolve(baseDir, scopeFileEnv)
    : path.join(baseDir, 'scope.example.json');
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
  const allowedPorts = Array.isArray(scopeDoc.allowed_ports) ? scopeDoc.allowed_ports.map(Number) : [80, 443];
  if (allowedPorts.length > 0 && !allowedPorts.includes(port)) {
    return { allowed: false, reason: `Port ${port} is not in allowed_ports (${allowedPorts.join(', ')})` };
  }
  return { allowed: true, host: hostCheck.host, port, protocol: parsed.protocol };
}
