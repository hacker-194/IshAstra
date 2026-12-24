import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { checkScopeGate } from '../lib/scope_gate.js';
import { validateWebhookDestination } from '../lib/ssrf_guard.js';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { runAdapterScan } from '../lib/scanner.js';
import { freePort } from './helpers/server.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function bootTestServer(extraEnv = {}) {
  const port = await freePort();
  const apiKey = 'ishastra_gap_test_admin_key_2026_!#';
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
  for (let i = 0; i < 200; i++) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) {
        healthy = true;
        break;
      }
    } catch {
      // wait
    }
    await sleep(150);
  }
  assert.equal(healthy, true, 'Test server must become healthy');
  return { child, baseUrl, apiKey };
}

test('Gap 1: Scope Gate must reject expired scope documents (expires_at in the past)', () => {
  const expiredScope = {
    include: ['allowed.example.com'],
    exclude: [],
    allowed_ports: [443],
    expires_at: '2020-01-01T00:00:00Z',
  };
  const res = checkScopeGate('https://allowed.example.com/', expiredScope);
  assert.equal(res.allowed, false, 'Expired scope must be denied fail-closed');
  assert.match(res.reason, /expired/i);
});

test('Gap 2: runAdapterScan called directly must enforce scopeDoc before any outbound fetch/socket', async () => {
  let fetchCalled = false;
  const result = await runAdapterScan(
    'quick-evidence',
    'https://forbidden.example.org/',
    ['ishastra-git-exposure', 'ishastra-tcp'],
    ADAPTER_LIST,
    {
      scopeDoc: { include: ['allowed.example.com'], exclude: [], allowed_ports: [443] },
      dnsLookup: PUBLIC_DNS,
      fetch: async () => {
        fetchCalled = true;
        return new Response('should never run', { status: 200 });
      },
    },
  );
  assert.equal(fetchCalled, false, 'Direct runAdapterScan must not call fetch for out-of-scope target');
  assert.equal(result.runs['ishastra-git-exposure'].state, 'blocked');
  assert.equal(result.runs['ishastra-tcp'].state, 'blocked');
});

test('Gap 3: API bypasses — passport probe, revoked policy, non-admin schedule trigger, and local target testing', async () => {
  const allowedHits = [];
  const forbiddenHits = [];
  const allowedSrv = await startLocalServer((req, res) => {
    allowedHits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Strict-Transport-Security': 'max-age=31536000' });
    res.end('ok');
  });
  const forbiddenSrv = await startLocalServer((req, res) => {
    forbiddenHits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('secret-forbidden');
  });

  const { child, baseUrl, apiKey } = await bootTestServer({
    ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
  });
  const adminHeaders = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    // Configure scope allowing ONLY 127.0.0.1 on allowedSrv.port
    const scopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        program: 'Local Scope Enforcement Test',
        include: ['127.0.0.1'],
        exclude: [],
        allowed_ports: [allowedSrv.port],
      }),
    });
    assert.equal(scopeRes.status, 200);

    // 3a. Passport probe must enforce Scope Gate (out-of-scope target MUST return 403, not 200)
    const pstRes = await fetch(`${baseUrl}/api/passports`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ org_name: 'Vendor One', domain: '127.0.0.1' }),
    });
    assert.equal(pstRes.status, 201);
    const passport = await pstRes.json();

    const probeDenied = await fetch(`${baseUrl}/api/passports/${passport.id}/probe`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ target: 'https://outofscope-vendor.invalid/' }),
    });
    assert.equal(probeDenied.status, 403, 'Passport probe must enforce Scope Gate with HTTP 403');

    // 3b. Revoked policy must NOT authorize outbound assessments
    const polRes = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        name: 'Temp Policy',
        include: ['127.0.0.1'],
        allowed_ports: [forbiddenSrv.port],
      }),
    });
    assert.equal(polRes.status, 201);
    const pol = await polRes.json();
    const revokeRes = await fetch(`${baseUrl}/api/policies/${pol.policy_id}/revoke`, {
      method: 'POST',
      headers: adminHeaders,
    });
    assert.equal(revokeRes.status, 200);

    const revokedAssess = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        target: `${forbiddenSrv.baseUrl}/`,
        policy_id: pol.policy_id,
        profile: 'quick-evidence',
      }),
    });
    assert.equal(revokedAssess.status, 403, 'Revoked policy must be rejected before outbound connection');
    assert.equal(forbiddenHits.length, 0, 'Forbidden server must receive 0 requests from revoked policy');

    // 3c. Non-admin tenant must NOT be able to trigger admin schedule run
    const tnRes = await fetch(`${baseUrl}/api/tenants`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ tenant_id: 'std-user', display_name: 'Std User', tier: 'standard' }),
    });
    assert.equal(tnRes.status, 201);
    const keyRes = await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ name: 'std-key', tenant_id: 'std-user' }),
    });
    const stdKey = (await keyRes.json()).key;
    const schedRunRes = await fetch(`${baseUrl}/api/schedules/run`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${stdKey}`, 'Content-Type': 'application/json' },
    });
    assert.equal(schedRunRes.status, 403, 'Non-admin tenant must not invoke /api/schedules/run');

    // 3d. Authorized local target succeeds when ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1
    const okAssess = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ target: `${allowedSrv.baseUrl}/`, profile: 'quick-evidence' }),
    });
    assert.equal(okAssess.status, 201);
    const okJob = await okAssess.json();
    assert.equal(okJob.http_probe?.mode, 'live_checked');
    assert.ok(allowedHits.length >= 1, 'Allowed local target must receive live probe');
    assert.equal(forbiddenHits.length, 0, 'Forbidden local target must receive zero hits');
  } finally {
    child.kill('SIGTERM');
    allowedSrv.server.close();
    forbiddenSrv.server.close();
    await sleep(100);
  }
});

test('Gap 4: Webhook destinations enforce DNS SSRF check and ISHASTRA_WEBHOOK_ALLOWLIST', async () => {
  const blockedDns = await validateWebhookDestination('https://rebind.attacker.example/hook', {
    dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
  });
  assert.equal(blockedDns.ok, false);
  assert.equal(blockedDns.blocked, true);
  assert.match(blockedDns.reason, /169\.254\.169\.254/);

  const disallowedHost = await validateWebhookDestination('https://other.example.com/hook', {
    allowlist: 'hooks.slack.com,*.trusted.example',
    dnsLookup: PUBLIC_DNS,
  });
  assert.equal(disallowedHost.ok, false);
  assert.equal(disallowedHost.blocked, true);

  const allowedHook = await validateWebhookDestination('https://alerts.trusted.example/hook', {
    allowlist: 'hooks.slack.com,*.trusted.example',
    dnsLookup: PUBLIC_DNS,
  });
  assert.equal(allowedHook.ok, true);
  assert.deepEqual(allowedHook.ips, ['93.184.216.34']);
});

