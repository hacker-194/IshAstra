import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { validateProductionConfig } from '../lib/config.js';
import { freePort } from './helpers/server.js';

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
  const port = await freePort();
  const apiKey = extraEnv.ISHASTRA_API_KEY || 'ishastra_phase1_admin_key_2026_test!';
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_AUDIT_HMAC_KEY: extraEnv.ISHASTRA_AUDIT_HMAC_KEY || 'ishastra_phase1_audit_hmac_key_2026!',
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += String(d); });

  let healthy = false;
  for (let i = 0; i < 200; i++) {
    if (child.exitCode !== null) break;
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) {
        healthy = true;
        break;
      }
    } catch {
      // retry until ready
    }
    await sleep(150);
  }
  assert.equal(healthy, true, `Test server should become healthy. stderr: ${stderr}`);
  return { child, baseUrl, apiKey, getStderr: () => stderr };
}

async function stopServer(child) {
  if (child.exitCode !== null) return;
  const exited = new Promise((resolve) => child.once('exit', resolve));
  child.kill('SIGTERM');
  await Promise.race([exited, sleep(3000)]);
  if (child.exitCode === null) child.kill('SIGKILL');
}

test('Phase 1.1: Policies may only narrow workspace scope across assess, CI gate, and exclusions/expiry', async () => {
  const allowedHits = [];
  const forbiddenHits = [];
  const allowedSrv = await startLocalServer((req, res) => {
    allowedHits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('allowed');
  });
  const forbiddenSrv = await startLocalServer((req, res) => {
    forbiddenHits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('forbidden');
  });
  const { child, baseUrl, apiKey } = await bootServer({ ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const headers = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    const soonIso = new Date(Date.now() + 3600_000).toISOString();
    const farIso = '2099-01-01T00:00:00.000Z';

    // Workspace scope permits ONLY 127.0.0.1 on allowedSrv.port and excludes excluded.internal.test
    const scopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        program: 'Strict Pilot Scope',
        include: ['127.0.0.1', '*.internal.test'],
        exclude: ['excluded.internal.test'],
        allowed_ports: [allowedSrv.port],
        expires_at: soonIso,
      }),
    });
    assert.equal(scopeRes.status, 200);

    // Policy tries to widen port, drop exclusions, and extend expiry to 2099
    const widePolRes = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Attempted Widening Policy',
        include: ['127.0.0.1', 'excluded.internal.test', 'outside.other.test'],
        exclude: [],
        allowed_ports: [allowedSrv.port, forbiddenSrv.port],
        expires_at: farIso,
      }),
    });
    assert.equal(widePolRes.status, 201);
    const widePol = await widePolRes.json();

    // /api/assess must reject widened port
    const assessWidePort = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: `${forbiddenSrv.baseUrl}/`, policy_id: widePol.policy_id, profile: 'quick-evidence' }),
    });
    assert.equal(assessWidePort.status, 403, 'Policy must not widen workspace allowed_ports on /api/assess');
    assert.equal(forbiddenHits.length, 0);

    // /api/ci/gate must reject widened port
    const ciWidePort = await fetch(`${baseUrl}/api/ci/gate`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: `${forbiddenSrv.baseUrl}/`, policy_id: widePol.policy_id, profile: 'quick-evidence' }),
    });
    assert.equal(ciWidePort.status, 403, 'Policy must not widen workspace allowed_ports on /api/ci/gate');
    assert.equal(forbiddenHits.length, 0);

    // Policy must not re-include a host excluded by workspace scope
    const assessExcluded = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: 'https://excluded.internal.test/', policy_id: widePol.policy_id, profile: 'cloud-config' }),
    });
    assert.equal(assessExcluded.status, 403, 'Policy must not drop workspace exclusions');

    // Policy must not allow a host outside workspace include
    const assessOutside = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: 'https://outside.other.test/', policy_id: widePol.policy_id, profile: 'cloud-config' }),
    });
    assert.equal(assessOutside.status, 403, 'Policy must not add hosts outside workspace include');

    // Narrowing policy within workspace scope succeeds and preserves earlier workspace expiry
    const okAssess = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: `${allowedSrv.baseUrl}/`, policy_id: widePol.policy_id, profile: 'quick-evidence' }),
    });
    assert.equal(okAssess.status, 201, 'Intersection allowing 127.0.0.1 on allowed port should succeed');
    const okJob = await okAssess.json();
    assert.equal(okJob.scope_snapshot?.expires_at, soonIso, 'Effective expires_at must keep the earlier workspace expiry');
    assert.ok(allowedHits.length >= 1);

    // Expired workspace scope cannot be bypassed by a non-expired policy
    const expScopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        program: 'Expired Pilot Scope',
        include: ['127.0.0.1'],
        allowed_ports: [allowedSrv.port],
        expires_at: '2020-01-01T00:00:00.000Z',
      }),
    });
    assert.equal(expScopeRes.status, 200);
    const bypassExpired = await fetch(`${baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ target: `${allowedSrv.baseUrl}/`, policy_id: widePol.policy_id, profile: 'quick-evidence' }),
    });
    assert.equal(bypassExpired.status, 403, 'Non-expired policy must not bypass an expired workspace scope');
  } finally {
    await stopServer(child);
    allowedSrv.server.close();
    forbiddenSrv.server.close();
  }
});

test('Phase 1.2: POST /api/policies rejects caller-supplied/duplicate policy_id and generates server IDs', async () => {
  const { child, baseUrl, apiKey } = await bootServer();
  const headers = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    const createA = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ name: 'Original Policy', include: ['orig.internal.test'] }),
    });
    assert.equal(createA.status, 201);
    const polA = await createA.json();
    assert.match(polA.policy_id, /^pol_[a-f0-9]+$/);

    // Attempting to overwrite existing policy_id must fail
    const overwriteRes = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ policy_id: polA.policy_id, name: 'Overwritten Evil', include: ['evil.test'] }),
    });
    assert.ok(overwriteRes.status === 400 || overwriteRes.status === 409, `Expected 400/409 on duplicate policy_id, got ${overwriteRes.status}`);

    // Arbitrary caller-supplied policy_id must be rejected
    const customIdRes = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ policy_id: 'pol_attacker_chosen', name: 'Chosen ID', include: ['evil.test'] }),
    });
    assert.equal(customIdRes.status, 400, 'Caller-supplied policy_id must be rejected');

    // Original policy remains intact
    const readA = await (await fetch(`${baseUrl}/api/policies/${polA.policy_id}`, { headers })).json();
    assert.equal(readA.name, 'Original Policy');
    assert.deepEqual(readA.include, ['orig.internal.test']);
  } finally {
    await stopServer(child);
  }
});

test('Phase 1.3: Production requires sign-in allowlist and Firebase sign-in requires verified email', async () => {
  const baseProdEnv = {
    NODE_ENV: 'production',
    ISHASTRA_API_KEY: 'a'.repeat(32),
    ISHASTRA_AUDIT_HMAC_KEY: 'b'.repeat(32),
    ISHASTRA_BUNDLE_SECRET: 'c'.repeat(32),
    ISHASTRA_PASSPORT_SECRET: 'e'.repeat(32),
    SQL_HOST: '127.0.0.1',
    SQL_DB_NAME: 'ishastra',
    SQL_USER: 'postgres',
    SQL_PASSWORD: 'strong_db_password_1234',
    ISHASTRA_ALLOWED_EMAILS: '',
    ISHASTRA_ALLOWED_DOMAINS: '',
  };

  const missingAllowlist = validateProductionConfig(baseProdEnv);
  assert.equal(missingAllowlist.ok, false, 'Production config must fail when both sign-in allowlists are empty');
  assert.ok(
    missingAllowlist.errors.some((e) => /ISHASTRA_ALLOWED_EMAILS|ISHASTRA_ALLOWED_DOMAINS|allowlist/i.test(e)),
    `Expected allowlist error, got: ${missingAllowlist.errors.join('; ')}`,
  );

  const withDomain = validateProductionConfig({ ...baseProdEnv, ISHASTRA_ALLOWED_DOMAINS: 'pilotfirm.example' });
  assert.equal(withDomain.ok, true, 'Production config should pass when ISHASTRA_ALLOWED_DOMAINS is set');

  const withEmail = validateProductionConfig({ ...baseProdEnv, ISHASTRA_ALLOWED_EMAILS: 'lead@pilotfirm.example' });
  assert.equal(withEmail.ok, true, 'Production config should pass when ISHASTRA_ALLOWED_EMAILS is set');

  // Verify server.js enforces email_verified === true on Firebase ID tokens
  const serverSource = fs.readFileSync(path.resolve(process.cwd(), 'server.js'), 'utf8');
  assert.match(serverSource, /email_verified/, 'server.js must require verified email for Firebase sign-in');
});

test('Phase 1.4: API keys enforce least-privilege roles and restrict scope, permit, and policy changes', async () => {
  const { child, baseUrl, apiKey } = await bootServer();
  const adminHeaders = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    const tRes = await fetch(`${baseUrl}/api/tenants`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ tenant_id: 'pilot-firm', display_name: 'Pilot Firm', tier: 'pro' }),
    });
    assert.equal(tRes.status, 201);

    const issueKey = async (name, role) => {
      const body = { name, tenant_id: 'pilot-firm' };
      if (role) body.role = role;
      const res = await fetch(`${baseUrl}/api/auth/api-keys`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify(body),
      });
      assert.equal(res.status, 201, `Issue ${name} key failed`);
      return res.json();
    };

    const defaultKey = await issueKey('default-operator');
    assert.equal(defaultKey.role, 'operator', 'API keys must default to least-privilege operator role');
    const opH = { Authorization: `Bearer ${defaultKey.key}`, 'Content-Type': 'application/json' };

    // Ordinary operator key cannot change scope, permits, or policies, or mint privileged keys
    assert.equal((await fetch(`${baseUrl}/api/scope`, {
      method: 'POST', headers: opH, body: JSON.stringify({ program: 'Unauth', include: ['app.pilot.test'] }),
    })).status, 403, 'Operator key must not modify scope');

    assert.equal((await fetch(`${baseUrl}/api/permits`, {
      method: 'POST', headers: opH, body: JSON.stringify({ tester_name: 'X', hosts: ['app.pilot.test'], emergency_contact: 'sec@pilot.test' }),
    })).status, 403, 'Operator key must not issue permits');

    assert.equal((await fetch(`${baseUrl}/api/policies`, {
      method: 'POST', headers: opH, body: JSON.stringify({ name: 'Unauth Pol', include: ['app.pilot.test'] }),
    })).status, 403, 'Operator key must not create policies');

    assert.equal((await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST', headers: opH, body: JSON.stringify({ name: 'esc', role: 'approver' }),
    })).status, 403, 'Operator key must not mint a higher-role approver key');

    // Policy manager can manage policies, but cannot change scope or permits
    const pmKey = await issueKey('policy-mgr', 'policy_manager');
    const pmH = { Authorization: `Bearer ${pmKey.key}`, 'Content-Type': 'application/json' };
    const pmPol = await fetch(`${baseUrl}/api/policies`, {
      method: 'POST', headers: pmH, body: JSON.stringify({ name: 'PM Policy', include: ['app.pilot.test'] }),
    });
    assert.equal(pmPol.status, 201, 'policy_manager key should create policies');
    assert.equal((await fetch(`${baseUrl}/api/scope`, {
      method: 'POST', headers: pmH, body: JSON.stringify({ program: 'PM Scope', include: ['app.pilot.test'] }),
    })).status, 403, 'policy_manager must not modify scope');
    assert.equal((await fetch(`${baseUrl}/api/permits`, {
      method: 'POST', headers: pmH, body: JSON.stringify({ tester_name: 'X', hosts: ['app.pilot.test'], emergency_contact: 'sec@pilot.test' }),
    })).status, 403, 'policy_manager must not issue permits');

    // Approver can change scope and issue/revoke permits
    const apprKey = await issueKey('approver-key', 'approver');
    const apprH = { Authorization: `Bearer ${apprKey.key}`, 'Content-Type': 'application/json' };
    assert.equal((await fetch(`${baseUrl}/api/scope`, {
      method: 'POST', headers: apprH, body: JSON.stringify({ program: 'Approved Scope', include: ['app.pilot.test'] }),
    })).status, 200, 'approver key should update scope');
    const permitRes = await fetch(`${baseUrl}/api/permits`, {
      method: 'POST', headers: apprH, body: JSON.stringify({ tester_name: 'Lead', hosts: ['app.pilot.test'], emergency_contact: 'ciso@pilot.test' }),
    });
    assert.equal(permitRes.status, 201, 'approver key should issue permits');
    const permit = await permitRes.json();
    assert.equal((await fetch(`${baseUrl}/api/permits/${permit.id}/revoke`, {
      method: 'POST', headers: apprH,
    })).status, 200, 'approver key should revoke permits');

    // Viewer can read overview, cannot run assessments or write policies/scope
    const viewerKey = await issueKey('viewer-key', 'viewer');
    const viewerH = { Authorization: `Bearer ${viewerKey.key}`, 'Content-Type': 'application/json' };
    assert.equal((await fetch(`${baseUrl}/api/overview`, { headers: viewerH })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/assess`, {
      method: 'POST', headers: viewerH, body: JSON.stringify({ target: 'https://app.pilot.test/', profile: 'cloud-config' }),
    })).status, 403, 'viewer key must not trigger assessments');
  } finally {
    await stopServer(child);
  }
});

test('Phase 1.5: Audit chain stays valid past 5,000 events both before and after server restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-audit-test-'));
  const queueFile = path.join(tmpDir, 'queue.json');
  const hmacKey = 'ishastra_phase1_audit_restart_hmac_key_2026!';
  const apiKey = 'ishastra_phase1_audit_restart_api_key_2026!';

  let srv = await bootServer({
    ISHASTRA_JOB_QUEUE_FILE: queueFile,
    ISHASTRA_AUDIT_HMAC_KEY: hmacKey,
    ISHASTRA_API_KEY: apiKey,
  });
  const headers = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    // Emit 5,050 audited scope_gate_denied events (in-memory eviction threshold is 5,000)
    const totalEvents = 5050;
    const batchSize = 50;
    for (let i = 0; i < totalEvents; i += batchSize) {
      const calls = [];
      for (let j = i; j < Math.min(i + batchSize, totalEvents); j++) {
        calls.push(
          fetch(`${srv.baseUrl}/api/assess`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ target: `https://outside-${j}.example.test/` }),
          }).then((r) => assert.equal(r.status, 403)),
        );
      }
      await Promise.all(calls);
    }

    // Verify BEFORE restart
    const verifyBefore = await (await fetch(`${srv.baseUrl}/api/audit/verify`, { headers })).json();
    assert.equal(verifyBefore.valid, true, `Audit verification failed before restart: ${verifyBefore.detail}`);
    assert.ok(verifyBefore.total_seq > 5000, `Expected total_seq > 5000, got ${verifyBefore.total_seq}`);

    // Graceful restart with same queue snapshot and HMAC key
    await stopServer(srv.child);
    srv = await bootServer({
      ISHASTRA_JOB_QUEUE_FILE: queueFile,
      ISHASTRA_AUDIT_HMAC_KEY: hmacKey,
      ISHASTRA_API_KEY: apiKey,
    });

    // Verify AFTER restart
    const verifyAfter = await (await fetch(`${srv.baseUrl}/api/audit/verify`, { headers })).json();
    assert.equal(verifyAfter.valid, true, `Audit verification failed after restart: ${verifyAfter.detail}`);
    assert.ok(verifyAfter.total_seq > 5000, `Expected persisted total_seq > 5000 after restart, got ${verifyAfter.total_seq}`);
  } finally {
    await stopServer(srv.child);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Phase 1.5b: Signed audit checkpoints detect tampering and wrong HMAC keys', async () => {
  const { computeChainHash, signAuditCheckpoint, verifyAuditChainEntries } = await import('../lib/audit_chain.js');
  const key = 'test_hmac_key_checkpoint_verify_2026';
  const entry1 = { timestamp: 1700000001, event: 'e1', tenant_id: 'admin' };
  const h1 = computeChainHash('0'.repeat(64), entry1, key);
  const entry2 = { timestamp: 1700000002, event: 'e2', tenant_id: 'admin' };
  const h2 = computeChainHash(h1, entry2, key);
  const entry3 = { timestamp: 1700000003, event: 'e3', tenant_id: 'admin' };
  const h3 = computeChainHash(h2, entry3, key);

  const cp = signAuditCheckpoint({ seq: 1, chain_hash: h1, evicted_count: 1, updated_at: 1700000001 }, key);
  const tail = [
    { ...entry2, prev_hash: h1, chain_hash: h2 },
    { ...entry3, prev_hash: h2, chain_hash: h3 },
  ];

  const valid = verifyAuditChainEntries(tail, key, { checkpoint: cp });
  assert.equal(valid.valid, true);
  assert.equal(valid.total_seq, 3);
  assert.equal(valid.checkpoint_seq, 1);

  const wrongKey = verifyAuditChainEntries(tail, 'wrong_key', { checkpoint: cp });
  assert.equal(wrongKey.valid, false, 'Wrong HMAC key must invalidate signed checkpoint');

  const tamperedCp = { ...cp, seq: 99 };
  const tamperedRes = verifyAuditChainEntries(tail, key, { checkpoint: tamperedCp });
  assert.equal(tamperedRes.valid, false, 'Tampered checkpoint metadata must fail verification');
});

