import { checkScopeGate, isLoopbackAllowed, normalizeCidr, normalizeHostPattern, readHostPatterns, readTarget } from '../lib/scope_gate.js';
import { cidrOverlapsPrivate, isPrivateOrBlockedHost } from '../lib/ssrf_guard.js';
import { PERMISSIONS } from '../lib/permissions.js';
import { readPorts, readExpiry } from '../lib/request_fields.js';

export function registerScopeRoutes(app, ctx) {
  const {
    appendAudit,
    commitWorkspaceChanges,
    getTenantScope,
    platformSettings,
    requireAuth,
    requireMfaIfEnforced,
    requirePermission,
    setTenantScope,
    VALID_RESIDENCY_REGIONS,
  } = ctx;

  app.get('/api/scope', requireAuth, (req, res) => {
    const scope = getTenantScope(req);
    if (!scope.doc) {
      return res.json({
        configured: false,
        mode: 'workspace',
        workspace_id: scope.tenant_id,
        source: scope.source,
        detail: 'No scope is recorded, so every scan is refused.',
      });
    }
    const d = scope.doc;
    return res.json({
      configured: true,
      mode: 'workspace',
      workspace_id: scope.tenant_id,
      source: scope.source,
      program: d.program || 'Unnamed Program',
      authorized_by: d.authorized_by || 'Unspecified',
      authorization_ref: d.authorization_ref || 'N/A',
      include: Array.isArray(d.include) ? d.include : [],
      exclude: Array.isArray(d.exclude) ? d.exclude : [],
      allowed_ports: Array.isArray(d.allowed_ports) ? d.allowed_ports : [80, 443],
      residency_region: d.residency_region || platformSettings.residency_region,
      expires_at: d.expires_at || null,
    });
  });

  app.post('/api/scope', requireAuth, requirePermission(PERMISSIONS.SCOPE_WRITE), requireMfaIfEnforced, async (req, res) => {
    const b = req.body || {};
    const include = readHostPatterns(b.include, 'include');
    if (include.length === 0) {
      return res.status(400).json({ detail: 'Scope must include at least one authorized host pattern' });
    }
    const internal = include.find((pattern) => {
      const cidr = normalizeCidr(pattern);
      if (cidr) return cidrOverlapsPrivate(cidr);
      const host = normalizeHostPattern(pattern).replace(/^\*\./, '');
      return isPrivateOrBlockedHost(host, { allowLoopback: isLoopbackAllowed(host) });
    });
    if (internal) {
      return res.status(400).json({ detail: `include: '${internal}' is a private address. IshAstra checks only what is reachable on the public internet.` });
    }
    const exclude = readHostPatterns(b.exclude, 'exclude');
    const allowedPorts = readPorts(b.allowed_ports, [80, 443]);
    const expiresAt = readExpiry(b.expires_at);

    const doc = {
      program: String(b.program || 'Authorized Security Program').trim(),
      authorized_by: String(b.authorized_by || req.tenant.tenant_id).trim(),
      authorization_ref: String(b.authorization_ref || `AUTH-${Date.now()}`).trim(),
      include,
      exclude,
      allowed_ports: allowedPorts,
      residency_region: VALID_RESIDENCY_REGIONS.has(b.residency_region) ? b.residency_region : platformSettings.residency_region,
      ...(expiresAt ? { expires_at: expiresAt } : {}),
    };
    const saved = setTenantScope(req, doc);
    await appendAudit({ event: 'scope_updated', target: doc.program, authorization_ref: doc.authorization_ref, expires_at: expiresAt, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ updated: true, workspace_id: saved.tenant_id, scope: saved.doc });
  });

  app.post('/api/scope/check', requireAuth, (req, res) => {
    const target = readTarget(req.body?.target);
    const scope = getTenantScope(req);
    const gate = checkScopeGate(target, scope.doc);
    res.json({ target, ...gate, source: scope.source, workspace_id: scope.tenant_id });
  });
}
