import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

    // 3. Test CI/CD Gate with in-scope target
    const ciGateRes = await fetch(`${baseUrl}/api/ci/gate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        target: 'https://api.examplebank.com/',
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
        target: 'https://unauthorized-hacker-target.com/',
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
    assert.equal(typeof reportJson.cryptographic_integrity.valid, 'boolean');
    assert.equal(typeof reportJson.signature, 'string');

    // 6. Test Executive Report HTML
    const reportHtmlRes = await fetch(`${baseUrl}/api/reports/executive?format=html`, {
      headers: authHeaders,
    });
    assert.equal(reportHtmlRes.status, 200);
    assert.ok(reportHtmlRes.headers.get('content-type').includes('text/html'));
    const reportHtml = await reportHtmlRes.text();
    assert.ok(reportHtml.includes('EXECUTIVE SECURITY AUDIT DOSSIER'));
    assert.ok(reportHtml.includes('Posture Index'));
    assert.ok(reportHtml.includes('window.print()'));
    assert.ok(reportHtml.includes('ISHASTRA-AUD-'));
  } finally {
    child.kill('SIGTERM');
  }
});
