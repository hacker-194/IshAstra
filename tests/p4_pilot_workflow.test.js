import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { boot, startTarget } from './helpers/server.js';

function startLocalFixture() {
  return new Promise((resolve) => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><h1>Local Pilot Fixture</h1></body></html>');
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        port: addr.port,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test('approve a scope, scan it, refuse what is outside, export signed records that show a change', async (t) => {
  const { api, baseUrl } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const hits = { inside: 0, outside: 0 };
  const count = (place) => (_req, res) => { hits[place] += 1; res.end('ok'); };
  const inside = await startTarget(t, count('inside'));
  const outside = await startTarget(t, count('outside'));
  assert.equal((await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [inside.port] })).status, 200);
  const { status, json: job } = await api('POST', '/api/assess', { target: inside.url });
  assert.deepEqual([status, job.state], [201, 'completed']);
  assert.equal((await api('POST', '/api/assess', { target: outside.url })).status, 403);
  assert.ok(hits.inside > 0);
  assert.equal(hits.outside, 0, 'nothing outside the scope is contacted');

  const { json: report } = await api('GET', '/api/reports/executive?format=json');
  const verify = async (value) => (await api('POST', '/api/reports/executive/verify', { report: value })).json.valid;
  assert.deepEqual([await verify(report), await verify({ ...report, posture_score: 100 })], [true, false]);
  const byStranger = async (body) => (await fetch(`${baseUrl}/api/reports/executive/verify`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body })).json();
  assert.equal((await byStranger(JSON.stringify(report))).valid, true, 'whoever was given the report can check it');
  assert.equal((await byStranger(`{"report_id":"x","signature":"x","x":${'['.repeat(1e5)}${']'.repeat(1e5)}}`)).valid, false, 'a hostile file is only not valid');
  const { json: bundle } = await api('POST', '/api/evidence/generate', { job_id: job.id });
  assert.equal((await api('POST', '/api/evidence/verify', { bundle })).json.valid, true);
  assert.equal((await api('GET', '/api/audit/verify')).json.valid, true);
});

test('P4 end-to-end pilot workflow: approval gate -> scan -> scope change invalidation -> import -> retest -> signed report', async (t) => {
  const fixture = await startLocalFixture();
  const server = await boot(t, { ISHASTRA_REQUIRE_APPROVAL: '1', ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const api = (method, route, body, key) => server.api(method, route, body, { key });

  try {
    // 1. Set explicit scope for local fixture only
    const future = new Date(Date.now() + 86400_000).toISOString();
    const scopeRes = await api('POST', '/api/scope', {
      include: ['127.0.0.1'],
      exclude: [],
      allowed_ports: [fixture.port],
      expires_at: future,
      signed_by: 'Local Fixture Owner',
    });
    assert.equal(scopeRes.status, 200);

    // 2. Scan must be BLOCKED (403) without valid customer approval
    const blockedRun = await api('POST', '/api/assess', {
      target: fixture.url,
      profile: 'quick-evidence',
    });
    assert.equal(blockedRun.status, 403);
    assert.equal(blockedRun.json.code, 'APPROVAL_REQUIRED');

    // 3. Domain ownership challenge creation
    const domRes = await api('POST', '/api/domains/challenge', { domain: 'app.example.test' });
    assert.equal(domRes.status, 201);
    assert.ok(domRes.json.txt_value.startsWith('ishastra-verify='));
    assert.ok(domRes.json.note.includes('does not replace'));
    const domCheck = await api('POST', `/api/domains/${domRes.json.id}/verify`);
    assert.equal(domCheck.status, 400);
    assert.match(domCheck.json.detail, /_ishastra\.app\.example\.test/, 'says where the record was expected');

    // 4. Create customer approval request and approve it
    const aprCreate = await api('POST', '/api/approvals', {
      approver_email: 'ciso@customer.test',
      approver_name: 'Customer CISO',
      targets: ['127.0.0.1'],
      allowed_ports: [fixture.port],
      methods: ['GET', 'HEAD'],
      expires_at: future,
      justification: 'Authorized local fixture pilot run',
    });
    assert.equal(aprCreate.status, 201);
    assert.equal(aprCreate.json.status, 'pending');

    const aprDecide = await api('POST', `/api/approvals/${encodeURIComponent(aprCreate.json.id)}/decide`, {
      decision: 'approve',
      note: 'Approved for local pilot window',
    });
    assert.equal(aprDecide.status, 200);
    assert.equal(aprDecide.json.status, 'approved');

    // 5. Scan now succeeds against local fixture
    const okRun = await api('POST', '/api/assess', {
      target: fixture.url,
      profile: 'quick-evidence',
    });
    assert.equal(okRun.status, 201);

    // 6. Changing scope invalidates approval and blocks scans again
    const scopeChanged = await api('POST', '/api/scope', {
      include: ['127.0.0.1', 'api.example.test'],
      exclude: [],
      allowed_ports: [fixture.port],
      expires_at: future,
      signed_by: 'Local Fixture Owner',
    });
    assert.equal(scopeChanged.status, 200);

    const blockedAfterChange = await api('POST', '/api/assess', {
      target: fixture.url,
      profile: 'quick-evidence',
    });
    assert.equal(blockedAfterChange.status, 403);
    assert.equal(blockedAfterChange.json.code, 'APPROVAL_REQUIRED');

    // 7. Import external scanner results (Nuclei) & retest finding
    const imported = await api('POST', '/api/imports/findings', {
      format: 'nuclei',
      content: JSON.stringify({
        'template-id': 'pilot-header-missing',
        'matched-at': fixture.url,
        info: { name: 'Pilot Missing Header', severity: 'medium', description: 'CSP absent', remediation: 'Set CSP header' },
      }),
    });
    assert.equal(imported.status, 201);
    assert.equal(imported.json.created, 1);
    const fp = imported.json.items[0].fingerprint;
    assert.match(imported.json.items[0].evidence_hash, /^[a-f0-9]{64}$/);

    const retest = await api('POST', `/api/findings/${encodeURIComponent(fp)}/retest`, {
      outcome: 'reported_fixed',
      note: 'CSP header added on local fixture',
      evidence: 'Content-Security-Policy: default-src self',
    });
    assert.equal(retest.status, 200);
    assert.equal(retest.json.finding.status, 'resolved');
    assert.equal(retest.json.finding.retest_history.length, 1);

    // 8. Export and verify executive report + audit chain
    const report = await api('GET', '/api/reports/executive?format=json');
    assert.equal(report.status, 200);
    assert.ok(report.json.signature?.hmac_sha256);

    const audit = await api('GET', '/api/audit/verify');
    assert.equal(audit.status, 200);
    assert.equal(audit.json.valid, true);

    // 9. Error monitor endpoint is admin-only
    const viewerKeyRes = await api('POST', '/api/auth/api-keys', { name: 'readonly-test', role: 'viewer' });
    assert.equal(viewerKeyRes.status, 201);
    const viewerOps = await api('GET', '/api/ops/errors', undefined, viewerKeyRes.json.api_key);
    assert.equal(viewerOps.status, 403);
    const adminOps = await api('GET', '/api/ops/errors');
    assert.equal(adminOps.status, 200);
    assert.equal(typeof adminOps.json.buffered, 'number');
  } finally {
    await fixture.close();
  }
});
