import crypto from 'node:crypto';
import { evaluateFrameworkCoverage, getFrameworkById } from '../lib/compliance.js';
import { PERMISSIONS, TIER_ORDER, meetsPlanTier } from '../lib/permissions.js';
import { isHostAllowedInScope, readHostPatterns } from '../lib/scope_gate.js';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';
import { issueTestingPermit, verifyPermitToken } from './permits.js';

const VALID_REVIEW_STATUSES = new Set(['pending_review', 'verified', 'false_positive', 'risk_accepted', 'retest_requested']);
const SIGNED_OFF = new Set(['verified', 'false_positive', 'risk_accepted']);
const slugify = (text) =>
  String(text || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '') || 'item';

function requirePlanTier(minimumTier) {
  return (req, res, next) => {
    if (meetsPlanTier(req.tenant?.tier, minimumTier)) return next();
    return res.status(402).json({
      detail: `This workspace has the tier '${req.tenant?.tier || 'free'}'; this feature needs '${minimumTier}' or higher. Ask the platform administrator to change it.`,
    });
  };
}

export function registerEnterpriseRoutes(app, ctx) {
  const {
    appVersion,
    requireAuth,
    requireAdmin,
    requirePermission,
    requireMfaIfEnforced,
    isAdmin,
    computeComplianceContext,
    recentAuditCheck,
    getVisibleAuditLogs,
    getLastAuditHash,
    platformSettings,
    validResidencyRegions,
    signManifest,
    appendAudit,
    commitWorkspaceChanges,
    visibleValues,
    getVisibleRecord,
    getTenantScope,
    findings,
    ptaasReviews,
    permits,
    revokedPermits,
    tenants,
    deletedTenants,
    isDbActive,
    trackDbWrite,
    saveRevokedPermit,
    nowEpoch,
  } = ctx;

  app.get('/api/permits', requireAuth, requirePlanTier('standard'), (req, res) => {
    const items = visibleValues(permits, req)
      .sort((a, b) => b.valid_from - a.valid_from)
      .map((p) => ({
        ...p,
        status: revokedPermits.has(p.id) ? 'revoked' : (p.valid_until < nowEpoch() ? 'expired' : 'active'),
      }));
    res.json({ items, total: items.length });
  });

  app.post('/api/permits', requireAuth, requirePlanTier('standard'), requirePermission(PERMISSIONS.PERMIT_WRITE), requireMfaIfEnforced, async (req, res) => {
    const b = req.body || {};
    const testerName = String(b.tester_name || '').trim();
    const emergencyContact = String(b.emergency_contact || '').trim();
    const hosts = readHostPatterns(Array.isArray(b.hosts) ? b.hosts : String(b.hosts || '').split(/[\n,]+/), 'hosts');
    if (!testerName) return res.status(400).json({ detail: 'Authorized tester name is required' });
    if (!hosts.length) return res.status(400).json({ detail: 'At least one authorized host/domain is required' });
    if (hosts.length > 50) return res.status(400).json({ detail: 'One permit can name at most 50 hosts' });
    if (!emergencyContact) return res.status(400).json({ detail: 'Emergency stop contact is required' });
    const scopeDoc = getTenantScope(req).doc;
    const refused = hosts.map((host) => isHostAllowedInScope(host, scopeDoc)).find((check) => !check.allowed);
    if (refused) {
      return res.status(403).json({ detail: `A permit can only name hosts that the workspace scope authorizes. ${refused.reason}` });
    }
    const permit = issueTestingPermit({
      program: String(b.program || scopeDoc.program || 'Authorized Security Assessment').slice(0, 140),
      workspace: { id: req.tenant.tenant_id, name: req.tenant.name },
      issuedBy: String(b.issued_by || platformSettings.org_name || 'CISO Office').slice(0, 120),
      testerName: testerName.slice(0, 120),
      testerOrg: String(b.tester_org || 'Independent Researcher').slice(0, 120),
      hosts,
      validHours: Number(b.valid_hours) || 72,
      notAfter: scopeDoc.expires_at ? Math.floor(Date.parse(scopeDoc.expires_at) / 1000) : undefined,
      rulesOfEngagement: String(b.rules_of_engagement || 'Non-destructive testing only. No DoS, no data exfiltration, stop immediately upon accessing sensitive PII.').slice(0, 600),
      emergencyContact: emergencyContact.slice(0, 160),
    });
    const stored = { ...permit, tenant_id: req.tenant.tenant_id };
    permits.set(permit.id, stored);
    await appendAudit({ event: 'permit_issued', target: permit.id, tester: permit.tester_name, hosts: permit.hosts.join(','), tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(stored);
  });

  app.post('/api/permits/verify', requireAuth, requirePlanTier('standard'), (req, res) => {
    const result = verifyPermitToken(req.body?.token, revokedPermits);
    res.status(result.valid ? 200 : 400).json(result);
  });

  app.post('/api/permits/:id/revoke', requireAuth, requirePlanTier('standard'), requirePermission(PERMISSIONS.PERMIT_WRITE), async (req, res) => {
    const p = getVisibleRecord(permits, req, req.params.id);
    if (!p) return res.status(404).json({ detail: 'Permit not found' });
    revokedPermits.add(p.id);
    p.status = 'revoked';
    p.revoked_at = nowEpoch();
    permits.set(p.id, p);
    if (isDbActive()) {
      trackDbWrite(saveRevokedPermit(p.id, req.user?.uid));
    }
    await appendAudit({ event: 'permit_revoked_killswitch', target: p.id, tester: p.tester_name, tenant_id: p.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ id: p.id, status: 'revoked', revoked_at: p.revoked_at });
  });

  app.get('/api/compliance/evidence-pack/:id', requireAuth, requirePlanTier('standard'), async (req, res) => {
    const fw = getFrameworkById(req.params.id);
    if (!fw) return res.status(404).json({ detail: 'Framework not found' });
    const locale = req.query.locale === 'ne' ? 'ne' : 'en';
    const evaluated = evaluateFrameworkCoverage(fw, await computeComplianceContext(req.tenant.tenant_id));
    const generatedIso = new Date().toISOString();
    const chainStatus = await recentAuditCheck();
    const visibleAuditCount = (await getVisibleAuditLogs(req)).length;
    const pack = {
      schema: 'ishastra-compliance-evidence-v2',
      product: locale === 'ne' ? 'इशअस्त्र (IshAstra)' : 'IshAstra',
      version: appVersion,
      locale,
      generated_at: generatedIso,
      generated_bs: formatBikramSambat(new Date(generatedIso), locale),
      residency_region: platformSettings.residency_region,
      disclaimer: locale === 'ne'
        ? 'यो नियन्त्रण नक्साङ्कन सूचनाको लागि मात्र हो; औपचारिक नियामकीय प्रमाणीकरणको लागि अधिकृत लेखापरीक्षकको हस्ताक्षर आवश्यक हुन्छ।'
        : 'This mapping is for information. Formal acceptance by a regulator needs the sign-off of an accredited auditor.',
      framework: evaluated,
      audit_chain: {
        valid: chainStatus.valid,
        length: visibleAuditCount,
        detail: isAdmin(req) ? chainStatus.detail : `Verified workspace entries (${visibleAuditCount})`,
      },
      latest_audit_hash: getLastAuditHash(),
    };
    const signature = signManifest(pack);
    await appendAudit({
      event: 'compliance_pack_exported',
      target: fw.id,
      locale,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ pack, signature, algorithm: 'HMAC-SHA256' });
  });

  app.get('/api/ptaas/reviews', requireAuth, requirePlanTier('pro'), (req, res) => {
    const items = visibleValues(ptaasReviews, req).reverse();
    res.json({ items, total: items.length });
  });

  app.post('/api/ptaas/reviews', requireAuth, requirePlanTier('pro'), async (req, res) => {
    const b = req.body || {};
    const findingFp = String(b.finding_fingerprint || '').trim();
    const reviewer = String(b.reviewer || '').trim();
    if (!reviewer) return res.status(400).json({ detail: 'Reviewer name or email is required' });
    if (findingFp && !getVisibleRecord(findings, req, findingFp)) {
      return res.status(404).json({ detail: 'Unknown finding' });
    }
    const id = `rev_${crypto.randomBytes(5).toString('hex')}`;
    const review = {
      id,
      tenant_id: req.tenant.tenant_id,
      finding_fingerprint: findingFp || null,
      job_id: String(b.job_id || '').trim() || null,
      target: String(b.target || getTenantScope(req).doc?.include?.[0] || 'workspace').trim(),
      reviewer,
      reviewer_credentials: String(b.reviewer_credentials || 'Independent Security Tester').trim(),
      status: 'pending_review',
      exploitability_notes: String(b.exploitability_notes || '').trim(),
      attestation_hash: null,
      created_at: nowEpoch(),
      updated_at: nowEpoch(),
    };
    ptaasReviews.set(id, review);
    await appendAudit({ event: 'ptaas_review_created', target: id, reviewer, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(review);
  });

  app.patch('/api/ptaas/reviews/:id', requireAuth, requirePlanTier('pro'), async (req, res) => {
    const review = getVisibleRecord(ptaasReviews, req, req.params.id);
    if (!review) return res.status(404).json({ detail: 'Review item not found' });
    const b = req.body || {};
    const status = b.status ?? review.status;
    if (!VALID_REVIEW_STATUSES.has(status)) return res.status(400).json({ detail: `Unknown review status '${status}'` });
    const signedOff = SIGNED_OFF.has(status);
    const notes = typeof b.exploitability_notes === 'string' ? b.exploitability_notes.trim() : review.exploitability_notes;
    if (signedOff && !notes) {
      return res.status(400).json({ detail: 'A sign-off needs the result of the reviewer in exploitability_notes' });
    }
    review.exploitability_notes = notes;
    if (typeof b.reviewer === 'string' && b.reviewer.trim()) review.reviewer = b.reviewer.trim();
    if (typeof b.reviewer_credentials === 'string') review.reviewer_credentials = b.reviewer_credentials.trim();
    review.status = status;
    review.updated_at = nowEpoch();
    review.attestation_hash = null;
    if (signedOff) {
      review.attestation_hash = signManifest({
        type: 'ptaas_review',
        id: review.id,
        reviewer: review.reviewer,
        credentials: review.reviewer_credentials,
        status: review.status,
        notes: review.exploitability_notes,
        updated_at: review.updated_at,
      });
    }
    if (review.finding_fingerprint) {
      const f = getVisibleRecord(findings, req, review.finding_fingerprint);
      if (f) {
        const closedByReview = String(f.verification || '').startsWith('human_') && ['false_positive', 'risk_accepted'].includes(f.status);
        if (signedOff) {
          f.verification = `human_${review.status}`;
          if (review.status === 'false_positive') f.status = 'false_positive';
          else if (review.status === 'risk_accepted') f.status = 'risk_accepted';
          else if (closedByReview) f.status = 'open';
        } else if (closedByReview) {
          f.status = 'open';
          f.verification = `human_${review.status}`;
        }
        findings.set(f.fingerprint, f);
      }
    }
    ptaasReviews.set(review.id, review);
    await appendAudit({ event: 'ptaas_review_updated', target: review.id, status: review.status, attestation: Boolean(review.attestation_hash), tenant_id: review.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(review);
  });

  app.post('/api/tenants', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
    const { tier = 'standard' } = req.body ?? {};
    if (!TIER_ORDER.includes(tier)) return res.status(400).json({ detail: `tier must be one of: ${TIER_ORDER.join(', ')}` });
    const tenantId = slugify(req.body?.tenant_id || req.body?.name);
    if (tenants.has(tenantId)) return res.status(409).json({ detail: `Tenant '${tenantId}' already exists` });
    if (deletedTenants.has(tenantId)) return res.status(409).json({ detail: `'${tenantId}' belonged to a deleted tenant, whose entries stay in the audit log. Choose another ID.` });
    const rec = {
      tenant_id: tenantId,
      name: String(req.body?.display_name || req.body?.name || tenantId).trim(),
      email: String(req.body?.email || '').trim(),
      tier,
      status: 'active',
      active: true,
      admin: false,
      scope: 'write',
      residency_region: validResidencyRegions.has(req.body?.residency_region) ? req.body.residency_region : platformSettings.residency_region,
      created_at: nowEpoch(),
    };
    tenants.set(tenantId, rec);
    await appendAudit({ event: 'tenant_created', target: tenantId, tier: rec.tier, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(rec);
  });
}
