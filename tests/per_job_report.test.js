import test from 'node:test';
import assert from 'node:assert/strict';
import { buildExecutiveReportData, renderExecutiveReportHtml } from '../lib/executive_report.js';
import { boot, startTarget } from './helpers/server.js';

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

test('an administrator gets the report of the workspace that was scanned', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', ISHASTRA_ENTERPRISE: '1' });
  const target = await startTarget(t);
  assert.equal((await api('POST', '/api/scope', { program: 'Own program', include: ['own.example.test'] })).status, 200);
  assert.equal((await api('POST', '/api/tenants', { tenant_id: 'bank', display_name: 'Customer Bank', tier: 'pro' })).status, 201);
  const customer = { key: (await api('POST', '/api/auth/api-keys', { name: 'key', tenant_id: 'bank', role: 'approver' })).json.api_key };
  assert.equal((await api('POST', '/api/scope', { program: 'Bank program', include: ['127.0.0.1'], allowed_ports: [target.port] }, customer)).status, 200);
  const { json: job } = await api('POST', '/api/assess', { target: target.url }, customer);

  const { json: report } = await api('GET', `/api/assess/${job.id}/report?format=json`);
  assert.deepEqual([report.tenant_id, report.workspace, report.scope.program], ['bank', 'Customer Bank', 'Bank program']);
  assert.deepEqual(report.recent_jobs.map((j) => j.id), [job.id]);
});
