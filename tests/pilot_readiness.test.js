import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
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
  const port = String(4400 + Math.floor(Math.random() * 400));
  const apiKey = 'ishastra_pilot_ready_key_2026_!@#$';
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_BUNDLE_SECRET: 'pilot-bundle-signing-secret-32bytes!',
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
  assert.equal(healthy, true, 'Server must start and become healthy');
  return { child, baseUrl, apiKey };
}

test('Pilot #1: Dockerfile copies firebase-applet-config.json required by src/lib/firebase-admin.ts', () => {
  const dockerfile = fs.readFileSync(path.join(ROOT_DIR, 'Dockerfile'), 'utf8');
  const dockerignore = fs.readFileSync(path.join(ROOT_DIR, '.dockerignore'), 'utf8');
  const firebaseAdmin = fs.readFileSync(path.join(ROOT_DIR, 'src/lib/firebase-admin.ts'), 'utf8');
  assert.match(firebaseAdmin, /firebase-applet-config\.json/);
  assert.match(dockerfile, /firebase-applet-config\.json/, 'Dockerfile must COPY firebase-applet-config.json so container boots');
  assert.doesNotMatch(dockerignore, /^firebase-applet-config\.json$/m, '.dockerignore must not ignore firebase-applet-config.json');
});

test('Pilot #2/#5/#8: Admin schedule run succeeds, /api/scope honors expires_at, and signed executive reports verify canonical JSON', async () => {
  const localSrv = await startLocalServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Strict-Transport-Security': 'max-age=31536000' });
    res.end('ok');
  });
  const { child, baseUrl, apiKey } = await bootServer({ ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const adminHeaders = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
    // Scope with future expires_at must be saved and returned
    const futureIso = new Date(Date.now() + 3600 * 1000).toISOString();
    const scopeRes = await fetch(`${baseUrl}/api/scope`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({
        program: 'Pilot Scope',
        include: ['127.0.0.1'],
        exclude: [],
        allowed_ports: [localSrv.port],
        expires_at: futureIso,
      }),
    });
    assert.equal(scopeRes.status, 200);
    const scopeJson = await scopeRes.json();
    assert.equal(scopeJson.scope.expires_at, futureIso, 'POST /api/scope must preserve expires_at');

    // Register an in-scope asset, then trigger POST /api/schedules/run (previously threw candidateTargets ReferenceError 500)
    const assetRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify({ asset: `${localSrv.baseUrl}/` }),
    });
    assert.equal(assetRes.status, 201);

    const schedRun = await fetch(`${baseUrl}/api/schedules/run`, {
      method: 'POST',
      headers: adminHeaders,
    });
    assert.equal(schedRun.status, 200, 'POST /api/schedules/run must not crash with ReferenceError');
    const schedBody = await schedRun.json();
    assert.equal(schedBody.success, true);
    assert.equal(schedBody.summary.target_count, 1);

    // Export signed executive report JSON, reorder keys, and verify via /api/reports/executive/verify
    const execRes = await fetch(`${baseUrl}/api/reports/executive?format=json`, { headers: adminHeaders });
    assert.equal(execRes.status, 200);
    const report = await execRes.json();
    assert.ok(report.signature);

    // Reverse top-level key order (simulating PostgreSQL JSONB key reordering)
    const reordered = {};
    for (const k of Object.keys(report).reverse()) {
      reordered[k] = report[k];
    }
    const verifyRes = await fetch(`${baseUrl}/api/reports/executive/verify`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify(reordered),
    });
    assert.equal(verifyRes.status, 200, 'POST /api/reports/executive/verify must exist and verify canonical signature');
    const verifyBody = await verifyRes.json();
    assert.equal(verifyBody.valid, true, 'Executive report HMAC must remain valid after JSON key reordering');

    // Tampering report fails verification
    const tampered = { ...reordered, tenant_id: 'tampered-tenant' };
    const tamperedRes = await fetch(`${baseUrl}/api/reports/executive/verify`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify(tampered),
    });
    const tamperedBody = await tamperedRes.json();
    assert.equal(tamperedBody.valid, false);
  } finally {
    child.kill('SIGTERM');
    localSrv.server.close();
    await sleep(100);
  }
});
