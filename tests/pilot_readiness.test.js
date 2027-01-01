import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { bootServer, startLocalServer } from './helpers/server.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
test('Pilot #1: Dockerfile copies firebase-config.json required by src/lib/firebase-admin.ts', () => {
  const dockerfile = fs.readFileSync(path.join(ROOT_DIR, 'Dockerfile'), 'utf8');
  const dockerignore = fs.readFileSync(path.join(ROOT_DIR, '.dockerignore'), 'utf8');
  const firebaseAdmin = fs.readFileSync(path.join(ROOT_DIR, 'src/lib/firebase-admin.ts'), 'utf8');
  assert.match(firebaseAdmin, /firebase-config\.json/);
  assert.match(dockerfile, /firebase-config\.json/, 'Dockerfile must COPY firebase-config.json so container boots');
  assert.doesNotMatch(dockerignore, /^firebase-config\.json$/m, '.dockerignore must not ignore firebase-config.json');
});

test('Pilot #2/#5/#8: Admin schedule run succeeds, /api/scope honors expires_at, and signed executive reports verify canonical JSON', async () => {
  const localSrv = await startLocalServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Strict-Transport-Security': 'max-age=31536000' });
    res.end('ok');
  });
  const { apiKey, baseUrl, stop } = await bootServer({ ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const adminHeaders = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };

  try {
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

    const execRes = await fetch(`${baseUrl}/api/reports/executive?format=json`, { headers: adminHeaders });
    assert.equal(execRes.status, 200);
    const report = await execRes.json();
    assert.ok(report.signature);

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

    const tampered = { ...reordered, tenant_id: 'tampered-tenant' };
    const tamperedRes = await fetch(`${baseUrl}/api/reports/executive/verify`, {
      method: 'POST',
      headers: adminHeaders,
      body: JSON.stringify(tampered),
    });
    const tamperedBody = await tamperedRes.json();
    assert.equal(tamperedBody.valid, false);
  } finally {
    await stop();
    localSrv.server.close();
  }
});
