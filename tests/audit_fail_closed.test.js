import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function bootServer(extraEnv = {}) {
  const port = String(4500 + Math.floor(Math.random() * 400));
  const apiKey = 'ishastra_audit_failclosed_key_2026!';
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
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let healthy = false;
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) {
        healthy = true;
        break;
      }
    } catch {
      // retry
    }
    await sleep(150);
  }
  assert.equal(healthy, true, 'Server must start');
  return { child, baseUrl, apiKey };
}

test('Audit fail-closed: failed audit write aborts assessment with 503 BEFORE any outbound connection', async () => {
  const targetHits = [];
  const targetSrv = await startLocalServer((req, res) => {
    targetHits.push(req.url);
    res.writeHead(200);
    res.end('ok');
  });
  const { child, baseUrl, apiKey } = await bootServer({
    ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
    ISHASTRA_AUDIT_FAILURE_MODE: 'fail_assessments',
  });
  const headers = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    const scopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        program: 'Fail-Closed Audit Scope',
        include: ['127.0.0.1'],
        allowed_ports: [targetSrv.port],
      }),
    });
    assert.equal(scopeRes.status, 200);

    const assessRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: `${targetSrv.baseUrl}/`, profile: 'quick-evidence' }),
    });
    assert.equal(assessRes.status, 503, 'Audit write failure must stop the job with HTTP 503');
    assert.equal(targetHits.length, 0, 'Target must receive 0 outbound requests when audit logging fails');
  } finally {
    child.kill('SIGTERM');
    targetSrv.server.close();
    await sleep(100);
  }
});

test('Tenant isolation: overview audit_events, audit verify count, compliance pack audit tenant, and per-tenant retest credits', async () => {
  const { child, baseUrl, apiKey } = await bootServer();
  const adminHeaders = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    for (const tid of ['iso-a', 'iso-b']) {
      await fetch(`${baseUrl}/api/tenants`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ tenant_id: tid, display_name: tid, tier: 'pro' }),
      });
    }
    const keyA = await (await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST', headers: adminHeaders, body: JSON.stringify({ name: 'key-a', tenant_id: 'iso-a', role: 'approver' }),
    })).json();
    const keyB = await (await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST', headers: adminHeaders, body: JSON.stringify({ name: 'key-b', tenant_id: 'iso-b' }),
    })).json();
    const hA = { Authorization: `Bearer ${keyA.key}`, 'Content-Type': 'application/json' };
    const hB = { Authorization: `Bearer ${keyB.key}`, 'Content-Type': 'application/json' };

    // Generate audit events solely for tenant A
    await fetch(`${baseUrl}/api/scope`, {
      method: 'POST', headers: hA, body: JSON.stringify({ program: 'A', include: ['a.internal.test'] }),
    });
    await fetch(`${baseUrl}/api/assess`, {
      method: 'POST', headers: hA, body: JSON.stringify({ target: 'https://forbidden.a.test/', profile: 'cloud-config' }),
    });
    await fetch(`${baseUrl}/api/compliance/evidence-pack/nta-2077`, { headers: hA });

    const ovA = await (await fetch(`${baseUrl}/api/overview`, { headers: hA })).json();
    const ovB = await (await fetch(`${baseUrl}/api/overview`, { headers: hB })).json();
    assert.ok(ovA.audit_events >= 4, 'Tenant A sees its own audit events (key, scope, deny, compliance pack)');
    assert.equal(ovB.audit_events, 1, 'Tenant B overview must see only its own api_key_created event and 0 from tenant A or admin');

    const auditB = await (await fetch(`${baseUrl}/api/audit`, { headers: hB })).json();
    assert.equal(auditB.audit_logs.length, 1);
    assert.equal(auditB.audit_logs[0].tenant_id, 'iso-b');

    const verifyB = await (await fetch(`${baseUrl}/api/audit/verify`, { headers: hB })).json();
    assert.equal(verifyB.valid, true);
    assert.equal(verifyB.scope, 'workspace');
    assert.equal(verifyB.entries, 1, 'Non-admin tenant B must see only its workspace audit entry count');

    // Retest credits are per-tenant: tenant A requesting a retest does not decrement tenant B credits
    const revA = await (await fetch(`${baseUrl}/api/ptaas/reviews`, {
      method: 'POST', headers: hA, body: JSON.stringify({ reviewer: 'Alice' }),
    })).json();
    const updatedA = await (await fetch(`${baseUrl}/api/ptaas/reviews/${revA.id}`, {
      method: 'PATCH', headers: hA, body: JSON.stringify({ status: 'retest_requested' }),
    })).json();
    assert.equal(updatedA.retest_credits, 4);

    const ptaasB = await (await fetch(`${baseUrl}/api/ptaas/reviews`, { headers: hB })).json();
    assert.equal(ptaasB.retest_credits, 5, 'Tenant B retest credits must stay isolated from Tenant A');
  } finally {
    child.kill('SIGTERM');
    await sleep(100);
  }
});
