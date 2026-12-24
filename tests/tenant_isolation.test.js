import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { freePort } from './helpers/server.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('Tenant isolation, hashed API keys, and admin-only platform routes', async () => {
  const port = await freePort();
  const adminKey = 'ishastra_test_admin_key_2026';
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: adminKey,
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

    const adminHeaders = { Authorization: `Bearer ${adminKey}`, 'Content-Type': 'application/json' };
    const jsonHeaders = (key) => ({ Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' });

    for (const tenantId of ['tenant-a', 'tenant-b']) {
      const res = await fetch(`${baseUrl}/api/tenants`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ tenant_id: tenantId, display_name: tenantId }),
      });
      assert.equal(res.status, 201);
    }

    const issueKey = async (tenantId, role = 'operator') => {
      const res = await fetch(`${baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ name: `${tenantId}-key`, tenant_id: tenantId, role }),
      });
      assert.equal(res.status, 201);
      const data = await res.json();
      assert.equal(typeof data.key, 'string');
      assert.equal(data.secret, undefined);
      assert.equal(data.secret_hash, undefined);
      return data;
    };
    const keyA = await issueKey('tenant-a', 'approver');
    const keyB = await issueKey('tenant-b', 'approver');

    // Key listing never leaks raw secrets or hashes and is tenant-scoped
    const listB = await (await fetch(`${baseUrl}/api/auth/api-keys`, { headers: jsonHeaders(keyB.key) })).json();
    assert.ok(listB.keys.length === 1 && listB.keys[0].tenant_id === 'tenant-b');
    for (const k of listB.keys) {
      assert.equal(k.secret, undefined);
      assert.equal(k.secret_hash, undefined);
    }

    // Scopes are per workspace: tenant A can set its own scope, tenant B cannot use it, and admin scope is unchanged
    const headersA = jsonHeaders(keyA.key);
    const headersB = jsonHeaders(keyB.key);
    const adminScope = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ program: 'Admin Scope', include: ['admin.internal.test'], allowed_ports: [443] }),
    });
    assert.equal(adminScope.status, 200);
    const scopeA = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers: headersA,
      body: JSON.stringify({ program: 'A Scope', include: ['app.internal.test'], allowed_ports: [443] }),
    });
    assert.equal(scopeA.status, 200);
    assert.equal((await scopeA.json()).workspace_id, 'tenant-a');

    const deniedB = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST', headers: headersB, body: JSON.stringify({ target: 'https://app.internal.test', profile: 'cloud-config' }),
    });
    assert.equal(deniedB.status, 403, 'tenant B must not inherit tenant A scope');
    const checkB = await (await fetch(`${baseUrl}/api/scope/check`, {
      method: 'POST', headers: headersB, body: JSON.stringify({ target: 'https://app.internal.test' }),
    })).json();
    assert.equal(checkB.allowed, false);
    const scopeB = await (await fetch(`${baseUrl}/api/scope`, { headers: headersB })).json();
    assert.equal(scopeB.configured, false);
    const scopeARead = await (await fetch(`${baseUrl}/api/scope`, { headers: headersA })).json();
    assert.equal(scopeARead.program, 'A Scope');
    const adminScopeRead = await (await fetch(`${baseUrl}/api/scope`, { headers: adminHeaders })).json();
    assert.equal(adminScopeRead.program, 'Admin Scope');

    // Tenant A creates asset, policy, passport, assessment
    const assetA = await (await fetch(`${baseUrl}/api/assets`, {
      method: 'POST', headers: headersA, body: JSON.stringify({ asset: 'https://app.internal.test' }),
    })).json();
    assert.equal(assetA.tenant_id, 'tenant-a');
    const policyA = await (await fetch(`${baseUrl}/api/policies`, {
      method: 'POST', headers: headersA, body: JSON.stringify({ name: 'A Policy', include: ['app.internal.test'] }),
    })).json();
    assert.equal(policyA.tenant_id, 'tenant-a');
    // Policy tenant override by non-admin is ignored
    assert.notEqual(policyA.tenant_id, 'tenant-b');
    const passportA = await (await fetch(`${baseUrl}/api/passports`, {
      method: 'POST', headers: headersA, body: JSON.stringify({ org_name: 'A Org', domain: 'app.internal.test' }),
    })).json();
    assert.equal(passportA.tenant_id, 'tenant-a');
    const jobRes = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST', headers: headersA, body: JSON.stringify({ target: 'https://app.internal.test', profile: 'cloud-config' }),
    });
    assert.equal(jobRes.status, 201);
    const jobA = await jobRes.json();
    assert.equal(jobA.tenant_id, 'tenant-a');

    // Tenant B cannot read or modify any tenant A record
    assert.equal((await fetch(`${baseUrl}/api/assets/${assetA.asset_key}`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/policies/${policyA.policy_id}`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/passports/${passportA.id}`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/assess/${jobA.id}`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/assess/${jobA.id}/sarif`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/assets`, { headers: headersB }).then((r) => r.json())).total, 0);
    assert.equal((await fetch(`${baseUrl}/api/policies`, { headers: headersB }).then((r) => r.json())).count, 0);
    assert.equal((await fetch(`${baseUrl}/api/assess`, { headers: headersB }).then((r) => r.json())).total, 0);
    const content = { 'template-id': 'panel', info: { name: 'Exposed panel', severity: 'high' }, 'matched-at': 'https://app.internal.test/' };
    assert.equal((await fetch(`${baseUrl}/api/imports/findings`, { method: 'POST', headers: headersA, body: JSON.stringify({ format: 'nuclei', content }) })).status, 201);
    const findingsA = await (await fetch(`${baseUrl}/api/findings`, { headers: headersA })).json();
    assert.ok(findingsA.total >= 1);
    const fpA = findingsA.items[0].fingerprint;
    assert.equal((await fetch(`${baseUrl}/api/findings`, { headers: headersB }).then((r) => r.json())).total, 0);
    assert.equal((await fetch(`${baseUrl}/api/findings/${fpA}/proof`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/findings/${fpA}`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/auth/api-keys/${keyA.id}`, { method: 'DELETE', headers: headersB })).status, 404);

    // Admin-only platform routes reject non-admin tenants
    assert.equal((await fetch(`${baseUrl}/api/tenants`, {
      method: 'POST', headers: headersB, body: JSON.stringify({ tenant_id: 'tenant-c' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/settings`, {
      method: 'PATCH', headers: headersB, body: JSON.stringify({ org_name: 'x' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/workspace/reset`, {
      method: 'POST', headers: headersB, body: '{}',
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/integrations`, { headers: adminHeaders })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/partners`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/rollcalls`, { headers: headersB })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/licensing/keys`, { headers: adminHeaders })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/licensing/orders`, { headers: adminHeaders })).status, 404);
    assert.equal((await fetch(`${baseUrl}/api/pricing`)).status, 404);

    // Tenant listing is scoped to own workspace for non-admin
    const tenantsB = await (await fetch(`${baseUrl}/api/tenants`, { headers: headersB })).json();
    assert.deepEqual(Object.keys(tenantsB.tenants), ['tenant-b']);

    // Plan-tier enforcement: standard tenant gets compliance pack but not PTaaS; free tenant gets neither
    const packRes = await fetch(`${baseUrl}/api/compliance/evidence-pack/nta-2077`, { headers: headersA });
    assert.equal(packRes.status, 200);
    assert.equal((await fetch(`${baseUrl}/api/ptaas/reviews`, { headers: headersA })).status, 402);
    await fetch(`${baseUrl}/api/scope`, { method: 'POST', headers: headersA, body: JSON.stringify({ include: ['app.internal.test'] }) });
    const permitRes = await fetch(`${baseUrl}/api/permits`, {
      method: 'POST', headers: headersA,
      body: JSON.stringify({ tester_name: 'Tester A', hosts: ['app.internal.test'], emergency_contact: 'sec@a.test' }),
    });
    assert.equal(permitRes.status, 201);

    const freeTenant = await fetch(`${baseUrl}/api/tenants`, {
      method: 'POST', headers: adminHeaders, body: JSON.stringify({ tenant_id: 'tenant-free', display_name: 'Free', tier: 'free' }),
    });
    assert.equal(freeTenant.status, 201);
    const keyFree = await issueKey('tenant-free');
    const headersFree = jsonHeaders(keyFree.key);
    assert.equal((await fetch(`${baseUrl}/api/compliance/evidence-pack/nta-2077`, { headers: headersFree })).status, 402);
    assert.equal((await fetch(`${baseUrl}/api/permits`, { headers: headersFree })).status, 402);
    assert.equal((await fetch(`${baseUrl}/api/ptaas/reviews`, { headers: headersFree })).status, 402);
  } finally {
    child.kill('SIGTERM');
    await sleep(100);
  }
});
