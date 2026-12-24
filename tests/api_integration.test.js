import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('API integration: auth enforcement, Scope Gate 403, assessment SARIF/CI summary, SIEM export, and RBAC escalation block', async () => {
  const port = String(3300 + Math.floor(Math.random() * 500));
  const apiKey = 'ishastra_test_integration_key_2026';
  const baseUrl = `http://127.0.0.1:${port}`;

  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    let healthy = false;
    for (let i = 0; i < 200; i++) {
      try {
        const res = await fetch(`${baseUrl}/api/health`);
        if (res.ok) {
          healthy = true;
          break;
        }
      } catch {
        // retry until booted
      }
      await sleep(150);
    }
    assert.equal(healthy, true, 'Test server should become healthy');

    const authHeaders = {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    };

    // 0. Baseline security headers are present
    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.match(health.headers.get('content-security-policy') || '', /default-src 'self'/);
    assert.match(health.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);

    // 1. Unauthenticated protected endpoint returns 401
    const unauth = await fetch(`${baseUrl}/api/overview`);
    assert.equal(unauth.status, 401);

    // 2. Scope Gate rejects out-of-scope target with 403 and logs audit event
    const denied = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ target: 'https://unauthorized.invalid/login', profile: 'quick-evidence' }),
    });
    assert.equal(denied.status, 403);

    // 3. Configure local scope and execute authorized assessment (offline profile avoids external DNS waits)
    const scopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        program: 'Integration Test Scope',
        authorized_by: 'SecOps Lead',
        authorization_ref: 'AUTH-INT-2026',
        include: ['app.internal.test'],
        exclude: [],
        allowed_ports: [443],
      }),
    });
    assert.equal(scopeRes.status, 200);

    const jobRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ target: 'https://app.internal.test/api', profile: 'cloud-config' }),
    });
    assert.equal(jobRes.status, 201);
    const job = await jobRes.json();
    assert.equal(job.state, 'partial');
    assert.ok(job.findings.length >= 1);

    const sarif = await (await fetch(`${baseUrl}${job.sarif_url}`, { headers: authHeaders })).json();
    assert.equal(sarif.version, '2.1.0');
    const ci = await (await fetch(`${baseUrl}${job.ci_check_url}`, { headers: authHeaders })).json();
    assert.equal(ci.ci_gate, 'inconclusive', 'no check reached this host');

    // 4. SIEM Audit Export (NDJSON + CEF) and cryptographic chain verification
    const ndjsonRes = await fetch(`${baseUrl}/api/audit/export?format=ndjson`, { headers: authHeaders });
    assert.equal(ndjsonRes.status, 200);
    const ndjsonLines = (await ndjsonRes.text()).trim().split('\n');
    assert.ok(ndjsonLines.some((line) => JSON.parse(line).event === 'scope_gate_denied'));

    const cefRes = await fetch(`${baseUrl}/api/audit/export?format=cef`, { headers: authHeaders });
    assert.equal(cefRes.status, 200);
    const cefText = await cefRes.text();
    assert.ok(cefText.includes('CEF:0|IshAstra|Platform|4.0.2|'));

    const auditVerify = await (await fetch(`${baseUrl}/api/audit/verify`, { headers: authHeaders })).json();
    assert.equal(auditVerify.valid, true);

    // 5. RBAC privilege-escalation guard: viewer cannot assign org_admin
    const org = await (await fetch(`${baseUrl}/api/v2/orgs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Test Org' }),
    })).json();
    const member = await (await fetch(`${baseUrl}/api/v2/orgs/${org.org_id}/members`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ user_id: 'regular-user', role: 'viewer' }),
    })).json();
    // Create non-admin tenant + tenant-scoped API key & test role escalation block
    const tnRes = await fetch(`${baseUrl}/api/tenants`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ tenant_id: 'regular-user', display_name: 'Regular User' }),
    });
    assert.equal(tnRes.status, 201);
    const keyRes = await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'regular-user-key', tenant_id: 'regular-user' }),
    });
    assert.equal(keyRes.status, 201);
    const issuedKey = await keyRes.json();
    const escalated = await fetch(`${baseUrl}/api/v2/orgs/${org.org_id}/members/${member.membership_id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${issuedKey.key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'org_admin' }),
    });
    assert.equal(escalated.status, 403);
  } finally {
    child.kill('SIGTERM');
    await sleep(100);
  }
});
