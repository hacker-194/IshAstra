import { COMPLIANCE_FRAMEWORKS } from '../lib/compliance.js';
import { isOpenFinding } from '../lib/findings.js';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';
import { pingDatabase } from '../src/db/index.ts';

export function registerPlatformRoutes(app, ctx) {
  const {
    APP_VERSION,
    appendAudit,
    assets,
    commitWorkspaceChanges,
    dbActive,
    ensureDbHydrated,
    ENTERPRISE,
    findings,
    getAuditSeq,
    getLocalClusterRev,
    getMfaState,
    getVisibleAuditLogs,
    isAdmin,
    isDraining,
    isMfaRequired,
    jobs,
    nowEpoch,
    passports,
    permits,
    platformSettings,
    recentAuditCheck,
    requireAdmin,
    requireAuth,
    requireMfaIfEnforced,
    revokedPermits,
    STARTED_AT,
    tenants,
    VALID_RESIDENCY_REGIONS,
    visibleValues,
    workspaceUsesMfa,
  } = ctx;

  app.get('/api/health', (_req, res) => {
    res.json({
      status: isDraining() ? 'draining' : 'healthy',
      service: 'ishastra',
      version: APP_VERSION,
      uptime_seconds: Number(((Date.now() - STARTED_AT) / 1000).toFixed(1)),
    });
  });

  app.get('/api/ready', async (_req, res) => {
    let database = !isDraining();
    let chain = { valid: false };
    try {
      database &&= await pingDatabase(3000);
      if (database) {
        await ensureDbHydrated({ checkRevision: true });
        chain = await recentAuditCheck();
      }
    } catch (err) {
      console.error('[Ready] Database check failed:', err?.message || err);
      database = false;
    }
    const ready = database && chain.valid;
    res.status(ready ? 200 : 503).json({
      ready,
      status: isDraining() ? 'draining' : ready ? 'ready' : 'degraded',
      database,
      storage: dbActive ? 'postgresql' : 'in-memory',
      cloud_persistence: dbActive,
      cluster_revision: dbActive ? getLocalClusterRev() : null,
      audit_chain: chain.valid,
      audit_total_seq: chain.total_seq ?? getAuditSeq(),
      audit_verification_source: chain.source,
      residency_region: platformSettings.residency_region,
    });
  });

  app.get('/api/settings', requireAuth, (req, res) => {
    res.json({
      ...platformSettings,
      mfa_required: isMfaRequired(),
      mfa_enabled: workspaceUsesMfa(req.tenant.tenant_id),
      bs_today_en: formatBikramSambat(new Date(), 'en'),
      bs_today_ne: formatBikramSambat(new Date(), 'ne'),
      available_regions: Array.from(VALID_RESIDENCY_REGIONS),
    });
  });

  const requireMfaToRelax = (req, res, next) => (platformSettings.mfa_required && req.body?.mfa_required === false ? requireMfaIfEnforced(req, res, next) : next());

  app.patch('/api/settings', requireAuth, requireAdmin, requireMfaToRelax, async (req, res) => {
    const b = req.body || {};
    if (b.mfa_required === true && !isMfaRequired() && !getMfaState(req).enabled) {
      return res.status(400).json({ detail: 'Set up your own second factor before you require one from everybody.' });
    }
    if (typeof b.org_name === 'string' && b.org_name.trim()) platformSettings.org_name = b.org_name.trim().slice(0, 120);
    if (VALID_RESIDENCY_REGIONS.has(b.residency_region)) platformSettings.residency_region = b.residency_region;
    if (typeof b.mfa_required === 'boolean') platformSettings.mfa_required = b.mfa_required;
    await appendAudit({ event: 'settings_updated', target: 'platform', residency: platformSettings.residency_region, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ ...platformSettings, mfa_required: isMfaRequired(), mfa_enabled: workspaceUsesMfa(req.tenant.tenant_id) });
  });

  app.get('/api/trust', requireAuth, (_req, res) => {
    res.json({
      product: 'IshAstra',
      product_ne: 'इशअस्त्र',
      version: APP_VERSION,
      residency_region: platformSettings.residency_region,
      proves: [
        'Default-deny written authorization scope check before every assessment job',
        'Tamper-evident hash-chained audit trail with live verification',
        'SHA-256 pinned, HMAC-signed evidence bundle integrity via offline verifier',
        'Built-in RFC 6238 TOTP MFA & hashed recovery codes',
        'Results of independent reviewers, signed when they are recorded',
        'A fix, only when a new check no longer finds the problem, with a signed proof that anybody can check',
        `Which records support which clause of ${COMPLIANCE_FRAMEWORKS.length} regulations and standards, each with its source`,
      ],
      does_not_prove: [
        'Independent third-party penetration test of IshAstra',
        'SOC 2 Type II, ISO/IEC 27001, or PCI DSS certification (none issued yet)',
        'Acceptance by a regulator',
        'Local provider licensing (e.g. Singapore CSRO, Malaysia NACSA, India CERT-In empanelment)',
        'Zero compromise outside assessed targets or prior to deployment',
      ],
    });
  });

  app.get('/api/overview', requireAuth, async (req, res) => {
    const tenantId = req.tenant.tenant_id;
    const tenantJobs = visibleValues(jobs, req);
    const tenantFindings = visibleValues(findings, req);
    const tenantAssets = visibleValues(assets, req);
    const tenantPassports = visibleValues(passports, req);
    const tenantPermits = visibleValues(permits, req);
    const targetList = Array.from(new Set(tenantJobs.map((j) => j.target)));
    const totalFindings = tenantFindings.filter(isOpenFinding).length;
    const activePermits = tenantPermits.filter((p) => p.status === 'active' && !revokedPermits.has(p.id) && p.valid_until >= nowEpoch()).length;
    const verifiedPassports = tenantPassports.filter((p) => p.score >= 70).length;

    res.json({
      tenant_id: tenantId,
      tier: req.tenant.tier,
      is_admin: isAdmin(req),
      enterprise: ENTERPRISE,
      total_jobs: tenantJobs.length,
      total_findings: totalFindings,
      targets: targetList.slice(0, 10),
      total_targets: Math.max(targetList.length, tenantAssets.length),
      total_tenants: isAdmin(req) ? tenants.size : 1,
      audit_events: (await getVisibleAuditLogs(req)).length,
      mfa_enabled: workspaceUsesMfa(tenantId),
      residency_region: platformSettings.residency_region,
      bs_date_en: formatBikramSambat(new Date(), 'en'),
      bs_date_ne: formatBikramSambat(new Date(), 'ne'),
      passports_total: tenantPassports.length,
      passports_verified: verifiedPassports,
      active_permits: activePermits,
    });
  });
}
