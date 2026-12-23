import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
    srv.on('error', reject);
  });
}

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

async function waitForHealth(baseUrl) {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${baseUrl}/api/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Server did not become healthy in time');
}

test('P4 end-to-end pilot workflow: approval gate -> scan -> scope change invalidation -> import -> retest -> signed report', async () => {
  const fixture = await startLocalFixture();
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const adminKey = 'pilot-e2e-admin-key-1234567890';

  const child = spawn('node', ['--import', 'tsx/esm', 'server.js'], {
    env: {
      ...process.env,
      PORT: String(port),
      NODE_ENV: 'test',
      ISHASTRA_API_KEY: adminKey,
      ISHASTRA_AUDIT_HMAC_KEY: 'pilot-e2e-hmac-key-123456789012',
      ISHASTRA_BUNDLE_SECRET: 'pilot-e2e-bundle-key-1234567890',
      ISHASTRA_PASSPORT_SECRET: 'pilot-e2e-passport-1234567890',
      ISHASTRA_SCOPE_FILE: '',
      ISHASTRA_REQUIRE_APPROVAL: '1',
      ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
      ISHASTRA_JOB_QUEUE_FILE: 'off',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const api = async (method, route, body, token = adminKey) => {
    const res = await fetch(`${baseUrl}${route}`, {
      method,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json().catch(() => ({}));
    return { status: res.status, json };
  };

  try {
    await waitForHealth(baseUrl);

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
    const blockedRun = await api('POST', '/api/assessments', {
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
    const okRun = await api('POST', '/api/assessments', {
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

    const blockedAfterChange = await api('POST', '/api/assessments', {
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
      outcome: 'verified_fixed',
      note: 'Verified CSP header added on local fixture',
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
    child.kill('SIGTERM');
    await fixture.close();
  }
});
