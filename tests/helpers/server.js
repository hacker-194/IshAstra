import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { computeTotpCode } from '../../lib/mfa.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

export const totpNow = (secret) => computeTotpCode(secret, Math.floor(Date.now() / 30_000));

// Serves `handler` on a free local port; scans may reach it with ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1.
export async function startTarget(t, handler = (_req, res) => res.end('ok')) {
  const target = http.createServer(handler);
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  t.after(() => { target.close(); target.closeAllConnections(); });
  const { port } = target.address();
  return { url: `http://127.0.0.1:${port}/`, port };
}

// Boots server.js with local .env settings neutralized. api() sends JSON as the platform admin by default.
export async function bootServer(extraEnv = {}) {
  const port = await freePort();
  const apiKey = 'ishastra_hardening_admin_key_2026';
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['--import', 'tsx/esm', 'server.js'], {
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: String(port),
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_AUDIT_HMAC_KEY: 'ishastra_hardening_audit_key_2026',
      ISHASTRA_BUNDLE_SECRET: 'ishastra_hardening_bundle_key_2026',
      ISHASTRA_PASSPORT_SECRET: 'ishastra_hardening_passport_key_26',
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      ISHASTRA_REQUIRE_MFA: '0',
      ISHASTRA_REQUIRE_APPROVAL: '0',
      ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '0',
      ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '0',
      ISHASTRA_SCOPE_FILE: '',
      ISHASTRA_JOB_QUEUE_FILE: 'off',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', (d) => { output += d; });
  child.stderr.on('data', (d) => { output += d; });

  let healthy = false;
  for (let i = 0; i < 100 && child.exitCode === null && !healthy; i += 1) {
    healthy = await fetch(`${baseUrl}/api/health`).then((r) => r.ok, () => false);
    if (!healthy) await sleep(100);
  }
  assert.equal(healthy, true, `Server should become healthy. Output: ${output}`);

  async function api(method, path, body, { key = apiKey, headers = {} } = {}) {
    const res = await fetch(baseUrl + path, {
      method,
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, headers: res.headers, json: await res.json().catch(() => null) };
  }

  return {
    api,
    baseUrl,
    getOutput: () => output,
    async createKey(role) {
      const created = await api('POST', '/api/auth/api-keys', { name: `${role}-key`, role });
      assert.equal(created.status, 201);
      return { key: created.json.api_key, id: created.json.id };
    },
    exited: new Promise((resolve) => child.once('exit', resolve)), // resolves to the exit code
    stop() {
      child.kill('SIGTERM');
      return this.exited;
    },
  };
}

// The same, stopped when the test ends
export async function boot(t, env) {
  const server = await bootServer(env);
  t.after(() => server.stop());
  return server;
}
