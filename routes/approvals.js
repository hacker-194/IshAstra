import {
  computeScopeApprovalHash,
  createApprovalRequest,
  decideApprovalRequest,
  revokeApprovalRequest,
} from '../lib/approvals.js';
import {
  createDomainChallenge,
  verifyDomainOwnership,
} from '../lib/domain_verify.js';
import { PERMISSIONS } from '../lib/permissions.js';

export function registerApprovalRoutes(app, ctx) {
  const {
    requireAuth,
    requirePermission,
    approvals,
    domainVerifications,
    visibleValues,
    getVisibleRecord,
    getTenantScope,
    appendAudit,
    commitWorkspaceChanges,
    txtResolver,
  } = ctx;

  app.get('/api/approvals', requireAuth, (req, res) => {
    const scopeDoc = getTenantScope(req).doc;
    const currentHash = computeScopeApprovalHash(scopeDoc);
    const items = visibleValues(approvals, req)
      .sort((a, b) => (b.created_at || 0) - (a.created_at || 0))
      .map((a) => ({
        ...a,
        scope_matches_current: Boolean(currentHash && a.scope_hash === currentHash),
        expired: Date.parse(String(a.expires_at || '')) <= Date.now(),
      }));
    res.json({
      items,
      total: items.length,
      current_scope_hash: currentHash,
      enforcement_enabled: process.env.ISHASTRA_REQUIRE_APPROVAL === '1',
    });
  });

  app.get('/api/approvals/:id', requireAuth, (req, res) => {
    const record = getVisibleRecord(approvals, req, req.params.id);
    if (!record) return res.status(404).json({ detail: 'Approval request not found' });
    const currentHash = computeScopeApprovalHash(getTenantScope(req).doc);
    res.json({
      ...record,
      scope_matches_current: Boolean(currentHash && record.scope_hash === currentHash),
      expired: Date.parse(String(record.expires_at || '')) <= Date.now(),
    });
  });

  app.post('/api/approvals', requireAuth, async (req, res) => {
    const b = req.body || {};
    const scopeDoc = getTenantScope(req).doc;
    const created = createApprovalRequest({
      tenantId: req.tenant.tenant_id,
      requesterId: req.user?.uid || req.actorKeyId || req.tenant.tenant_id,
      requesterName: req.user?.email || req.tenant.name || req.tenant.tenant_id,
      approverEmail: b.approver_email,
      approverName: b.approver_name,
      targets: b.targets ?? scopeDoc?.include,
      exclude: b.exclude ?? scopeDoc?.exclude ?? [],
      allowedPorts: b.allowed_ports ?? scopeDoc?.allowed_ports ?? [80, 443],
      methods: b.methods ?? ['GET', 'HEAD'],
      expiresAt: b.expires_at ?? scopeDoc?.expires_at,
      justification: b.justification || '',
      scopeDoc,
    });
    if (!created.ok) {
      return res.status(created.status).json({ detail: created.detail });
    }
    approvals.set(created.approval.id, created.approval);
    await appendAudit({
      event: 'approval_requested',
      target: created.approval.id,
      approver_email: created.approval.approver_email,
      scope_hash: created.approval.scope_hash,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.status(201).json(created.approval);
  });

  app.post('/api/approvals/:id/decide', requireAuth, requirePermission(PERMISSIONS.SCOPE_WRITE), async (req, res) => {
    const existing = getVisibleRecord(approvals, req, req.params.id);
    if (!existing) return res.status(404).json({ detail: 'Approval request not found' });
    const b = req.body || {};
    const requireIndependent = b.require_independent_approver === true
      || process.env.ISHASTRA_REQUIRE_INDEPENDENT_APPROVER === '1';
    const result = decideApprovalRequest(existing, {
      decision: b.decision,
      actorId: req.user?.uid || req.actorKeyId || req.tenant.tenant_id,
      actorEmail: req.user?.email || b.approver_email || req.tenant.tenant_id,
      note: b.note || '',
      requireIndependentApprover: requireIndependent,
    });
    if (!result.ok) {
      return res.status(result.status).json({ detail: result.detail });
    }
    approvals.set(existing.id, result.approval);
    await appendAudit({
      event: result.approval.status === 'approved' ? 'approval_approved' : 'approval_rejected',
      target: existing.id,
      decided_by: result.approval.decided_by,
      scope_hash: result.approval.scope_hash,
      tenant_id: existing.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json(result.approval);
  });

  app.post('/api/approvals/:id/revoke', requireAuth, requirePermission(PERMISSIONS.SCOPE_WRITE), async (req, res) => {
    const existing = getVisibleRecord(approvals, req, req.params.id);
    if (!existing) return res.status(404).json({ detail: 'Approval request not found' });
    const result = revokeApprovalRequest(existing, {
      actorId: req.user?.email || req.user?.uid || req.tenant.tenant_id,
      reason: req.body?.reason || '',
    });
    approvals.set(existing.id, result.approval);
    await appendAudit({
      event: 'approval_revoked',
      target: existing.id,
      tenant_id: existing.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json(result.approval);
  });

  app.get('/api/domains', requireAuth, (req, res) => {
    const items = visibleValues(domainVerifications, req)
      .sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
    res.json({
      items,
      total: items.length,
      note: 'Domain ownership verification supports, but does not replace, written customer approval.',
    });
  });

  app.post('/api/domains/challenge', requireAuth, async (req, res) => {
    const created = createDomainChallenge({
      domain: req.body?.domain,
      tenantId: req.tenant.tenant_id,
      ttlDays: req.body?.ttl_days,
    });
    if (!created.ok) {
      return res.status(created.status).json({ detail: created.detail });
    }
    domainVerifications.set(created.record.id, created.record);
    await appendAudit({
      event: 'domain_challenge_created',
      target: created.record.domain,
      challenge_id: created.record.id,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.status(201).json(created.record);
  });

  app.post('/api/domains/:id/verify', requireAuth, async (req, res) => {
    const record = getVisibleRecord(domainVerifications, req, req.params.id);
    if (!record) return res.status(404).json({ detail: 'Domain verification challenge not found' });
    const result = await verifyDomainOwnership(record, {
      resolveTxt: typeof txtResolver === 'function' ? txtResolver : undefined,
    });
    if (result.verified) {
      record.status = 'verified';
      record.verified_at = result.verified_at;
      record.verified_via = result.verified_via;
      record.updated_at = result.verified_at;
      domainVerifications.set(record.id, record);
    }
    await appendAudit({
      event: result.verified ? 'domain_ownership_verified' : 'domain_ownership_check_failed',
      target: record.domain,
      challenge_id: record.id,
      tenant_id: record.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.status(result.verified ? 200 : 400).json({ ...result, record });
  });
}
