import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { freePort } from './helpers/server.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function bootServer() {
  const port = await freePort();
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
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let healthy = false;
  for (let i = 0; i < 200; i++) {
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

test('Tenant isolation: overview audit_events, audit verify count, compliance pack audit tenant, and reviews', async () => {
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

    await fetch(`${baseUrl}/api/ptaas/reviews`, { method: 'POST', headers: hA, body: JSON.stringify({ reviewer: 'Alice' }) });
    const reviewsOf = async (headers) => (await (await fetch(`${baseUrl}/api/ptaas/reviews`, { headers })).json()).total;
    assert.deepEqual([await reviewsOf(hA), await reviewsOf(hB)], [1, 0]);
  } finally {
    child.kill('SIGTERM');
    await sleep(100);
  }
});
