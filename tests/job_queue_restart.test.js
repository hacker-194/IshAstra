import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { loadLocalQueueSnapshot } from '../lib/job_queue.js';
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
  const apiKey = 'ishastra_queue_test_key_2026_!@#$';
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['--import', 'tsx/esm', 'server.js'], {
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_BUNDLE_SECRET: 'queue-bundle-signing-secret-32b!',
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      ISHASTRA_EXTERNAL_SCANNERS: '0',
      ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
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
      // retry
    }
    await sleep(120);
  }
  assert.equal(healthy, true, 'Server must start and become healthy');
  return { child, baseUrl, apiKey };
}

test('a queue file in the shared temporary folder counts only when nobody else can have written it', () => {
  const name = `ishastra-planted-${process.pid}.json`;
  const planted = path.join(os.tmpdir(), name);
  const load = () => loadLocalQueueSnapshot(path.join(os.tmpdir(), 'no-such-folder', name)).scopes;
  try {
    fs.writeFileSync(planted, JSON.stringify({ scopes: { admin: { doc: { include: ['*.example.test'] } } } }), { mode: 0o600 });
    assert.deepEqual(Object.keys(load()), ['admin']);
    fs.chmodSync(planted, 0o666);
    assert.deepEqual(load(), {}, 'others may write to it');
    fs.rmSync(planted);
    fs.symlinkSync('/etc/hostname', planted);
    assert.deepEqual(load(), {}, 'a link to a file of somebody else');
  } finally {
    fs.rmSync(planted, { force: true });
  }
});

test('Job Queue #4: Queued/in-flight jobs survive SIGKILL restart and finish automatically without manual re-submit', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-q-'));
  const queueFile = path.join(tmpDir, 'jobs.json');

  let slowDelayMs = 1500;
  let firstHitResolve;
  const firstHit = new Promise((resolve) => {
    firstHitResolve = resolve;
  });
  let hitCount = 0;

  const targetSrv = await startLocalServer((_req, res) => {
    hitCount += 1;
    if (hitCount === 1) firstHitResolve();
    setTimeout(() => {
      if (!res.writableEnded) {
        res.writeHead(200, { 'Content-Type': 'text/plain', 'Strict-Transport-Security': 'max-age=31536000' });
        res.end('ok');
      }
    }, slowDelayMs);
  });

  let srv1;
  let srv2;
  try {
    srv1 = await bootServer({ ISHASTRA_JOB_QUEUE_FILE: queueFile });
    const headers = { Authorization: `Bearer ${srv1.apiKey}`, 'Content-Type': 'application/json' };

    const scopeRes = await fetch(`${srv1.baseUrl}/api/scope`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        include: ['127.0.0.1'],
        exclude: [],
        allowed_ports: [targetSrv.port],
      }),
    });
    assert.equal(scopeRes.status, 200);

    const queueRes = await fetch(`${srv1.baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        target: `${targetSrv.baseUrl}/`,
        profile: 'quick-evidence',
        async: true,
      }),
    });
    assert.equal(queueRes.status, 202, 'async:true assessment must return HTTP 202 Accepted with durable job ID');
    const queuedJob = await queueRes.json();
    assert.ok(['queued', 'running'].includes(queuedJob.state));

    // Wait until the worker actually starts probing the slow target, then crash-kill server #1
    await firstHit;
    srv1.child.kill('SIGKILL');
    await new Promise((resolve) => srv1.child.once('exit', resolve));

    // Speed up target server for resumed attempt and boot server #2 against same queue file
    slowDelayMs = 10;
    const hitsBeforeRestart = hitCount;
    srv2 = await bootServer({ ISHASTRA_JOB_QUEUE_FILE: queueFile });

    let recovered = null;
    for (let i = 0; i < 40; i++) {
      const pollRes = await fetch(`${srv2.baseUrl}/api/assess/${queuedJob.id}`, {
        headers: { Authorization: `Bearer ${srv2.apiKey}` },
      });
      if (pollRes.ok) {
        const body = await pollRes.json();
        if (body.state === 'completed' || body.state === 'partial') {
          recovered = body;
          break;
        }
      }
      await sleep(100);
    }

    assert.ok(recovered, 'Job must be recovered and completed automatically after server restart');
    assert.equal(recovered.id, queuedJob.id);
    assert.ok((recovered.attempt || 1) >= 2, `Expected recovered attempt >= 2, got ${recovered.attempt}`);
    assert.ok(hitCount > hitsBeforeRestart, 'Resumed job must actually execute outbound scan checks against target');
  } finally {
    for (const s of [srv1, srv2]) {
      if (s && s.child.exitCode === null && s.child.signalCode === null) {
        const exited = new Promise((resolve) => s.child.once('exit', resolve));
        s.child.kill('SIGTERM');
        await exited;
      }
    }
    targetSrv.server.closeAllConnections?.();
    targetSrv.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Job Queue #4: Cancelled running job stops live probes and stays cancelled, and expired scope cancels on restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-q2-'));
  const queueFile = path.join(tmpDir, 'jobs.json');

  const sockets = new Set();
  let targetHitResolve;
  const targetHit = new Promise((resolve) => {
    targetHitResolve = resolve;
  });

  const hangingSrv = await startLocalServer((req, res) => {
    targetHitResolve();
    sockets.add(req.socket);
    req.socket.once('close', () => sockets.delete(req.socket));
    setTimeout(() => {
      if (!res.writableEnded) {
        res.writeHead(200);
        res.end('late');
      }
    }, 3000);
  });

  let srv1;
  let srv2;
  try {
    srv1 = await bootServer({ ISHASTRA_JOB_QUEUE_FILE: queueFile });
    const headers = { Authorization: `Bearer ${srv1.apiKey}`, 'Content-Type': 'application/json' };

    await fetch(`${srv1.baseUrl}/api/scope`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        include: ['127.0.0.1'],
        exclude: [],
        allowed_ports: [hangingSrv.port],
      }),
    });

    const startRes = await fetch(`${srv1.baseUrl}/api/assess`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        target: `${hangingSrv.baseUrl}/`,
        profile: 'quick-evidence',
        async: true,
      }),
    });
    assert.equal(startRes.status, 202);
    const job = await startRes.json();

    await targetHit;
    const cancelRes = await fetch(`${srv1.baseUrl}/api/assess/${job.id}/cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${srv1.apiKey}` },
    });
    assert.equal(cancelRes.status, 200);
    const cancelledBody = await cancelRes.json();
    assert.equal(cancelledBody.state, 'cancelled');

    // Wait briefly to verify async worker does not overwrite 'cancelled' with 'completed'
    await sleep(300);
    const afterRes = await fetch(`${srv1.baseUrl}/api/assess/${job.id}`, {
      headers: { Authorization: `Bearer ${srv1.apiKey}` },
    });
    const afterJob = await afterRes.json();
    assert.equal(afterJob.state, 'cancelled');

    srv1.child.kill('SIGTERM');
    await new Promise((resolve) => srv1.child.once('exit', resolve));

    // Pre-seed an expired queued job in queueFile and verify restart cancels it fail-closed with 0 hits
    let hitsAfterExpiry = 0;
    const expSrv = await startLocalServer((_req, res) => {
      hitsAfterExpiry += 1;
      res.writeHead(200);
      res.end('should-never-hit');
    });
    try {
      const current = JSON.parse(fs.readFileSync(queueFile, 'utf8'));
      const expiredIso = new Date(Date.now() - 60000).toISOString();
      current.jobs = current.jobs || [];
      current.jobs.push({
        id: 'job_expired_recover_1',
        tenant_id: 'admin',
        target: `${expSrv.baseUrl}/`,
        profile: 'quick-evidence',
        policy: 'runtime-updated',
        policy_id: null,
        priority: 'normal',
        state: 'queued',
        attempt: 0,
        trigger: 'manual',
        scope_snapshot: {
          include: ['127.0.0.1'],
          exclude: [],
          allowed_ports: [expSrv.port],
          expires_at: expiredIso,
        },
        created_at: Math.floor(Date.now() / 1000) - 120,
      });
      fs.writeFileSync(queueFile, JSON.stringify(current, null, 2));

      srv2 = await bootServer({ ISHASTRA_JOB_QUEUE_FILE: queueFile });
      let expiredJob = null;
      for (let i = 0; i < 30; i++) {
        const r = await fetch(`${srv2.baseUrl}/api/assess/job_expired_recover_1`, {
          headers: { Authorization: `Bearer ${srv2.apiKey}` },
        });
        if (r.ok) {
          const b = await r.json();
          if (b.state === 'cancelled') {
            expiredJob = b;
            break;
          }
        }
        await sleep(100);
      }
      assert.ok(expiredJob, 'Expired recovered job must transition cleanly to cancelled');
      assert.equal(hitsAfterExpiry, 0, 'Expired recovered job must make zero outbound requests');
    } finally {
      expSrv.server.closeAllConnections?.();
      expSrv.server.close();
    }
  } finally {
    for (const s of sockets) s.destroy();
    for (const s of [srv1, srv2]) {
      if (s && s.child.exitCode === null && s.child.signalCode === null) {
        const exited = new Promise((resolve) => s.child.once('exit', resolve));
        s.child.kill('SIGTERM');
        await exited;
      }
    }
    hangingSrv.server.closeAllConnections?.();
    hangingSrv.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
