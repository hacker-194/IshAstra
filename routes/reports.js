import { COMPLIANCE_FRAMEWORKS, evaluateFrameworkCoverage } from '../lib/compliance.js';
import { safeEqual } from '../lib/audit_chain.js';
import { buildExecutiveReportData, renderExecutiveReportHtml } from '../lib/executive_report.js';

export function registerReportRoutes(app, ctx) {
  const {
    APP_VERSION,
    computeComplianceContext,
    dbActive,
    DEFAULT_TENANT_ID,
    findings,
    getLastAuditHash,
    getTenantScope,
    getVisibleAssets,
    getVisibleRecord,
    isAdmin,
    jobs,
    platformSettings,
    recentAuditCheck,
    redactJob,
    requireAuth,
    scheduleSettings,
    signManifest,
    tenants,
    visibleValues,
    workspaceName,
  } = ctx;

  async function sendExecutiveReport(req, res, tenantId, records) {
    const tenant = tenants.get(tenantId);
    if (!tenant) return res.status(404).json({ detail: `Unknown workspace '${tenantId}'` });
    const workspace = { tenant };
    const complianceContext = await computeComplianceContext(tenantId);

    const reportData = buildExecutiveReportData({
      tenantId,
      workspaceName: workspaceName(tenantId),
      tenantTier: tenant.tier || 'standard',
      assetsList: getVisibleAssets(workspace),
      activeScope: getTenantScope(workspace).doc,
      platformSettings,
      dbActive,
      auditCheck: await recentAuditCheck(),
      lastAuditHash: getLastAuditHash(),
      evaluatedFrameworks: COMPLIANCE_FRAMEWORKS.map((fw) => evaluateFrameworkCoverage(fw, complianceContext)),
      mfaEnabled: complianceContext.mfaEnabled,
      version: APP_VERSION,
      signFn: (payload) => signManifest(payload),
      ...records(workspace),
    });

    const wantsHtml = req.query.format === 'html' || (req.headers.accept && req.headers.accept.includes('text/html') && req.query.format !== 'json');
    if (wantsHtml) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(renderExecutiveReportHtml(reportData));
    }
    return res.json(reportData);
  }

  app.get('/api/reports/executive', requireAuth, (req, res) => {
    const tenantId = isAdmin(req) && req.query.tenant_id ? String(req.query.tenant_id) : req.tenant.tenant_id;
    return sendExecutiveReport(req, res, tenantId, (workspace) => ({
      jobsList: visibleValues(jobs, workspace).map(redactJob),
      findingsList: visibleValues(findings, workspace),
      scheduleSettings: tenantId === DEFAULT_TENANT_ID ? scheduleSettings : null,
    }));
  });

  app.post('/api/reports/executive/verify', (req, res) => {
    const incoming = req.body?.report_id ? req.body : req.body?.report;
    if (!incoming || typeof incoming !== 'object' || !incoming.signature || !incoming.report_id) {
      return res.status(400).json({ valid: false, detail: 'Executive report JSON must include report_id and signature' });
    }
    const { signature, signature_algorithm: _alg, ...payload } = incoming;
    const providedSig = typeof signature === 'string' ? signature : signature?.hmac_sha256;
    let valid = false;
    try {
      valid = Boolean(providedSig) && safeEqual(signManifest(payload), String(providedSig));
    } catch {
    }
    res.json({
      valid,
      report_id: incoming.report_id,
      algorithm: 'HMAC-SHA256',
      checked_at: new Date().toISOString(),
      detail: valid
        ? 'The signature of the report is valid.'
        : 'This is not a report of this installation, or it was changed.',
    });
  });

  app.get('/api/assess/:jobId/report', requireAuth, (req, res) => {
    const job = getVisibleRecord(jobs, req, req.params.jobId);
    if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
    return sendExecutiveReport(req, res, job.tenant_id, () => ({ jobsList: [redactJob(job)], findingsList: job.findings || [], scheduleSettings: null }));
  });
}
