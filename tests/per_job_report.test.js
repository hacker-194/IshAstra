import test from 'node:test';
import assert from 'node:assert/strict';
import { buildExecutiveReportData, renderExecutiveReportHtml } from '../lib/executive_report.js';

// The per-assessment report (GET /api/assess/:jobId/report) reuses the executive
// report renderer, scoped to one job. This proves that scoping produces an
// actionable report: exactly this job, and its finding's remediation in the HTML.
test('per-assessment report is scoped to one job and shows its remediation', () => {
  const job = {
    id: 'job-123',
    target: 'https://app.example.com/',
    profile: 'quick-evidence',
    state: 'completed',
    created_at: 1,
    findings: [
      {
        fingerprint: 'fp-hsts',
        title: 'Missing Strict-Transport-Security (HSTS) Header',
        severity: 'medium',
        status: 'open',
        category: 'headers',
        asset: 'https://app.example.com',
        cwe: 'CWE-319',
        remediation: 'Send Strict-Transport-Security with a max-age of at least 15552000 and includeSubDomains.',
      },
    ],
  };

  const report = buildExecutiveReportData({
    tenantId: 'acme',
    tenantTier: 'standard',
    jobsList: [job],
    findingsList: job.findings,
    assetsList: [],
    activeScope: { include: ['app.example.com'], exclude: [], allowed_ports: [443] },
    platformSettings: { residency_region: 'nepal-onprem' },
    scheduleSettings: null,
    dbActive: false,
    auditCheck: { valid: true, length: 1 },
    lastAuditHash: 'genesis',
    evaluatedFrameworks: [],
    mfaEnabled: false,
    version: '4.0.2',
    signFn: () => 'deadbeef'.repeat(8),
  });

  assert.equal(report.recent_jobs.length, 1, 'report covers exactly this one job');
  assert.equal(report.recent_jobs[0].id, 'job-123');
  assert.equal(report.posture.open_findings_count, 1);
  assert.equal(report.top_findings[0].remediation, job.findings[0].remediation);

  const html = renderExecutiveReportHtml(report);
  assert.ok(html.includes('Missing Strict-Transport-Security'), 'finding title is in the report');
  assert.ok(html.includes('includeSubDomains'), 'the actionable remediation is in the report');
});
