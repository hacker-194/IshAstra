#!/usr/bin/env node
/**
 * Self-contained Pilot Flow Demo (localhost only):
 * 1. Approve written scope (with expiry)
 * 2. Scan an authorized local target
 * 3. Block an out-of-scope local target (and verify 0 connections reached it)
 * 4. Export a signed executive report + evidence bundle, verify signatures & tamper detection, and verify the audit hash chain
 */
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startLocalTarget(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function reqJson(baseUrl, apiKey, route, options = {}) {
  const res = await fetch(`${baseUrl}${route}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const body = await res.json().catch(() => null);
  return { status: res.status, ok: res.ok, body };
}

export async function runPilotFlowDemo({ silent = false } = {}) {
  const log = (...args) => {
    if (!silent) console.log(...args);
  };

  let forbiddenHits = 0;
  const allowedHits = [];
  const allowedSrv = await startLocalTarget((req, res) => {
    allowedHits.push(req.url);
    res.writeHead(200, {
      'Content-Type': 'application/json',
      Server: 'PilotTarget/1.0',
    });
    res.end(JSON.stringify({ ok: true, service: 'pilot-allowed-app' }));
  });
  const forbiddenSrv = await startLocalTarget((_req, res) => {
    forbiddenHits += 1;
    res.writeHead(200);
    res.end('must-never-be-touched');
  });

  const port = String(4700 + Math.floor(Math.random() * 500));
  const apiKey = `ishastra_demo_${crypto.randomBytes(16).toString('hex')}`;
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['--import', 'tsx/esm', 'server.js'], {
    cwd: ROOT_DIR,
    env: {
      ...process.env,
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_BUNDLE_SECRET: crypto.randomBytes(24).toString('hex'),
      ISHASTRA_AUDIT_HMAC_KEY: crypto.randomBytes(24).toString('hex'),
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      ISHASTRA_EXTERNAL_SCANNERS: '0',
      ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
      ISHASTRA_JOB_QUEUE_FILE: 'off',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    let healthy = false;
    for (let i = 0; i < 50; i++) {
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
    if (!healthy) {
      throw new Error('IshAstra local demo server failed to become healthy');
    }

    // 1. Approve Scope
    const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();
    const scopeRes = await reqJson(baseUrl, apiKey, '/api/scope', {
      method: 'POST',
      body: JSON.stringify({
        program: 'pilot-local-verification',
        include: ['127.0.0.1'],
        exclude: [],
        allowed_ports: [allowedSrv.port],
        expires_at: expiresAt,
      }),
    });
    if (!scopeRes.ok) {
      throw new Error(`Scope approval failed: ${scopeRes.status} ${JSON.stringify(scopeRes.body)}`);
    }
    log(`[1/4] Scope approved: 127.0.0.1 port ${allowedSrv.port} (expires ${expiresAt})`);

    // 2. Scan authorized target
    const scanRes = await reqJson(baseUrl, apiKey, '/api/assess', {
      method: 'POST',
      body: JSON.stringify({
        target: `${allowedSrv.baseUrl}/`,
        profile: 'quick-evidence',
      }),
    });
    if (scanRes.status !== 201) {
      throw new Error(`Authorized scan failed: ${scanRes.status} ${JSON.stringify(scanRes.body)}`);
    }
    log(`[2/4] Authorized scan finished: ${scanRes.body.id} state=${scanRes.body.state} findings=${scanRes.body.findings.length}`);

    // 3. Block out-of-scope target (forbidden port)
    const blockedRes = await reqJson(baseUrl, apiKey, '/api/assess', {
      method: 'POST',
      body: JSON.stringify({
        target: `${forbiddenSrv.baseUrl}/`,
        profile: 'quick-evidence',
      }),
    });
    if (blockedRes.status !== 403 || forbiddenHits !== 0) {
      throw new Error(`Out-of-scope block invariant failed: status=${blockedRes.status}, forbiddenHits=${forbiddenHits}`);
    }
    log(`[3/4] Out-of-scope scan blocked: HTTP 403 (${blockedRes.body.detail}); forbidden target hits=${forbiddenHits}`);

    // 4. Export signed executive report + verify + test tamper detection + audit verify
    const reportRes = await reqJson(baseUrl, apiKey, '/api/reports/executive?format=json');
    if (!reportRes.ok || !reportRes.body?.signature) {
      throw new Error(`Executive report export failed: ${reportRes.status}`);
    }
    const verifyOk = await reqJson(baseUrl, apiKey, '/api/reports/executive/verify', {
      method: 'POST',
      body: JSON.stringify({ report: reportRes.body }),
    });
    const tamperedReport = { ...reportRes.body, posture_score: 100 };
    const verifyTampered = await reqJson(baseUrl, apiKey, '/api/reports/executive/verify', {
      method: 'POST',
      body: JSON.stringify({ report: tamperedReport }),
    });
    const evidenceRes = await reqJson(baseUrl, apiKey, '/api/evidence/generate', {
      method: 'POST',
      body: JSON.stringify({ job_id: scanRes.body.id }),
    });
    const evidenceVerify = await reqJson(baseUrl, apiKey, '/api/evidence/verify', {
      method: 'POST',
      body: JSON.stringify({ bundle: evidenceRes.body.bundle || evidenceRes.body }),
    });
    const auditVerify = await reqJson(baseUrl, apiKey, '/api/audit/verify');

    if (!verifyOk.body?.valid || verifyTampered.body?.valid !== false || !evidenceVerify.body?.valid || !auditVerify.body?.valid) {
      throw new Error('Cryptographic report, evidence, or audit verification failed');
    }

    log(`[4/4] Signed executive report ${reportRes.body.report_id} verified (valid=true, tampered_valid=${verifyTampered.body.valid}); audit_chain_valid=${auditVerify.body.valid} (${auditVerify.body.entries} entries)`);

    return {
      scope: scopeRes.body,
      scan: scanRes.body,
      blocked: blockedRes.body,
      forbiddenHits,
      allowedHitsCount: allowedHits.length,
      report: reportRes.body,
      reportVerifyValid: verifyOk.body.valid,
      tamperDetected: verifyTampered.body.valid === false,
      evidenceVerifyValid: evidenceVerify.body.valid,
      auditVerify: auditVerify.body,
    };
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = new Promise((resolve) => child.once('exit', resolve));
      child.kill('SIGTERM');
      await exited;
    }
    allowedSrv.server.closeAllConnections?.();
    allowedSrv.server.close();
    forbiddenSrv.server.closeAllConnections?.();
    forbiddenSrv.server.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runPilotFlowDemo()
    .then(() => {
      console.log('==> Pilot flow complete: scope approved -> scan ran -> out-of-scope blocked -> signed report verified.');
    })
    .catch((err) => {
      console.error('Pilot flow demo failed:', err.message);
      process.exit(1);
    });
}
