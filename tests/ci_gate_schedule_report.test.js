import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  buildExecutiveReportData,
  computeExecutiveScore,
  renderExecutiveReportHtml,
} from '../lib/executive_report.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('Executive report scoring and HTML XSS escaping', () => {
  const findingsList = [
    { fingerprint: 'fp1', title: 'Missing HSTS', severity: 'medium', status: 'open', asset: 'https://example.com', cwe: 'CWE-319' },
    { fingerprint: 'fp2', title: 'Fixed Critical', severity: 'critical', status: 'resolved', asset: 'https://example.com', cwe: 'CWE-89' },
  ];
  assert.equal(computeExecutiveScore(findingsList, true, true), 100);
  assert.equal(computeExecutiveScore([{ severity: 'critical', status: 'open' }], false, false), 85);

  const report = buildExecutiveReportData({
    tenantId: 'tenant<script>alert(1)</script>',
    tenantTier: 'pro',
    jobsList: [],
    findingsList,
    assetsList: [{ asset: 'https://x.test/<img src=x onerror=alert(1)>', asset_type: 'web<svg>', open_finding_count: 1 }],
    activeScope: { include: ['*.example.com', '<script>xss</script>'], exclude: [], allowed_ports: [80, 443] },
    platformSettings: { residency_region: 'nepal-onprem', audit_retention_days: 2555 },
    scheduleSettings: { enabled: true, frequency: 'daily', profile: 'quick-evidence' },
    dbActive: false,
    auditCheck: { valid: true, length: 4 },
    lastAuditHash: 'abc123',
    evaluatedFrameworks: [{ id: 'nta-2077', name: 'NTA Byelaw', category: 'Reg<script>', controls: 10, passing: 8, failing: 1, pending: 1 }],
    mfaEnabled: true,
    version: '4.0.2',
    signFn: () => 'deadbeef'.repeat(8),
  });

  const html = renderExecutiveReportHtml(report);
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(!html.includes('<script>xss</script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(html.includes('Sovereign Workspace Ledger'));
});

test('Continuous Schedules, CI/CD Gate, and Executive Audit Report Endpoints', async () => {
  const port = String(3400 + Math.floor(Math.random() * 500));
  const apiKey = 'ishastra_ci_gate_test_key_32bytes_min!';
  const baseUrl = `http://127.0.0.1:${port}`;

  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      ISHASTRA_SCOPE_FILE: '',
      ISHASTRA_JOB_QUEUE_FILE: 'off',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    let healthy = false;
    for (let i = 0; i < 40; i++) {
      try {
        const res = await fetch(`${baseUrl}/api/health`);
        if (res.ok) {
          healthy = true;
          break;
        }
      } catch {
        // waiting for server
      }
      await sleep(150);
    }
    assert.equal(healthy, true, 'Server must start and become healthy');

    const authHeaders = {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    };

    // 1. Test Schedule settings retrieval
    const schedGet = await fetch(`${baseUrl}/api/schedules`, { headers: authHeaders });
    assert.equal(schedGet.status, 200);
    const schedData = await schedGet.json();
    assert.equal(typeof schedData.enabled, 'boolean');
    assert.equal(typeof schedData.frequency, 'string');

    // 2. Test Schedule configuration update
    const schedPost = await fetch(`${baseUrl}/api/schedules`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        enabled: true,
        frequency: 'hourly',
        profile: 'quick-evidence',
      }),
    });
    assert.equal(schedPost.status, 200);
    const updatedSched = await schedPost.json();
    assert.equal(updatedSched.success, true);
    assert.equal(updatedSched.schedule.frequency, 'hourly');
    assert.ok(updatedSched.schedule.next_run_at > 0);

    // Approve explicit scope before running CI/CD gate (no default scope fallback)
    const scopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        program: 'ci-gate-test',
        include: ['api.example.test'],
        exclude: [],
        allowed_ports: [80, 443],
        expires_at: new Date(Date.now() + 3600 * 1000).toISOString(),
      }),
    });
    assert.equal(scopeRes.status, 200);

    // 3. Test CI/CD Gate with in-scope target
    const ciGateRes = await fetch(`${baseUrl}/api/ci/gate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        target: 'https://api.example.test/',
        profile: 'quick-evidence',
        fail_on: 'critical',
      }),
    });
    // In scope, evaluated cleanly
    assert.ok(ciGateRes.status === 200 || ciGateRes.status === 422, 'CI gate should return 200 or 422 depending on findings');
    const ciGateBody = await ciGateRes.json();
    assert.equal(typeof ciGateBody.passed, 'boolean');
    assert.equal(typeof ciGateBody.exit_code, 'number');
    assert.ok(ciGateBody.counts !== undefined);
    assert.ok(ciGateBody.sarif !== undefined);
    assert.ok(ciGateBody.audit_chain_hash !== undefined);

    // 4. Test CI/CD Gate with out-of-scope target
    const ciGateDenied = await fetch(`${baseUrl}/api/ci/gate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        target: 'https://unauthorized.example.test/',
        fail_on: 'high',
      }),
    });
    assert.equal(ciGateDenied.status, 403);
    const deniedBody = await ciGateDenied.json();
    assert.equal(deniedBody.passed, false);
    assert.equal(deniedBody.exit_code, 2);

    // 5. Test Executive Report JSON
    const reportJsonRes = await fetch(`${baseUrl}/api/reports/executive?format=json`, {
      headers: authHeaders,
    });
    assert.equal(reportJsonRes.status, 200);
    const reportJson = await reportJsonRes.json();
    assert.ok(reportJson.report_id.startsWith('ISHASTRA-AUD-'));
    assert.equal(typeof reportJson.posture.score, 'number');
    assert.equal(typeof reportJson.posture.rating, 'string');
    assert.equal(reportJson.cryptographic_integrity.valid, true);
    assert.ok(reportJson.cryptographic_integrity.chain_length > 0, 'chain_length must reflect verified audit entries');
    assert.ok(reportJson.signature?.hmac_sha256, 'signature must carry an hmac_sha256 digest');

    // 6. Test Executive Report HTML (CSP-safe print handler + no inline scripts)
    const reportHtmlRes = await fetch(`${baseUrl}/api/reports/executive?format=html`, {
      headers: authHeaders,
    });
    assert.equal(reportHtmlRes.status, 200);
    assert.ok(reportHtmlRes.headers.get('content-type').includes('text/html'));
    const reportHtml = await reportHtmlRes.text();
    assert.ok(reportHtml.includes('EXECUTIVE SECURITY AUDIT DOSSIER'));
    assert.ok(reportHtml.includes('Posture Index'));
    assert.ok(reportHtml.includes('id="btn-exec-print"'));
    assert.ok(reportHtml.includes('/static/executive-report.js'));
    assert.ok(!reportHtml.includes('onclick="window.print()"'));
    assert.ok(reportHtml.includes('ISHASTRA-AUD-'));

    // 7. Test favicon.ico route returns 200
    const favRes = await fetch(`${baseUrl}/favicon.ico`);
    assert.equal(favRes.status, 200);
  } finally {
    child.kill('SIGTERM');
  }
});
