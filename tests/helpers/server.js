import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { computeTotpCode } from '../../lib/mfa.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export const totpNow = (secret) => computeTotpCode(secret, Math.floor(Date.now() / 30_000));
// Every code works once. The next one is accepted already, for clocks that are a little ahead.
export const totpNext = (secret) => computeTotpCode(secret, Math.floor(Date.now() / 30_000) + 1);

// A port of this test process, below the kernel's ephemeral range, so that test files that start at the same time do not pick the same port.
let nextPort = 10_000 + (process.pid % 18_000);
export async function freePort() {
  for (let i = 0; i < 100; i += 1) {
    const port = nextPort;
    nextPort = nextPort >= 27_999 ? 10_000 : nextPort + 1;
    const server = http.createServer();
    try {
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', resolve);
      });
      await new Promise((resolve) => server.close(resolve));
      return String(port);
    } catch {
      // Another process is using this port. Try the next one.
    }
  }
  throw new Error('No free local port found');
}

// Serves `handler` on a free local port; scans may reach it with ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1.
export async function startTarget(t, handler = (_req, res) => res.end('ok')) {
  const target = http.createServer(handler);
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  t.after(() => { target.close(); target.closeAllConnections(); });
  const { port } = target.address();
  return { url: `http://127.0.0.1:${port}/`, port };
}

// Stands in for Google sign-in with the protocol of the Firebase emulator. signIn() returns the bearer token of a person.
export async function startSignIn(t) {
  const { projectId } = JSON.parse(readFileSync('firebase-config.json', 'utf8'));
  const { port } = await startTarget(t, (req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => res.end(JSON.stringify({ users: [{ localId: JSON.parse(body).localId[0] }] })));
  });
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return {
    env: { FIREBASE_AUTH_EMULATOR_HOST: `127.0.0.1:${port}` },
    signIn(email, claims = {}) {
      const now = Math.floor(Date.now() / 1000);
      const uid = email.replace(/\W/g, '-');
      return { key: `${encode({ alg: 'none', typ: 'JWT' })}.${encode({
        iss: `https://securetoken.google.com/${projectId}`, aud: projectId, sub: uid, user_id: uid, auth_time: now, iat: now, exp: now + 3600,
        email, email_verified: true, name: email.split('@')[0], firebase: { sign_in_provider: 'google.com', identities: {} }, ...claims,
      })}.` };
    },
  };
}

// Boots server.js with local .env settings neutralized. api() sends JSON as the platform admin by default.
export async function bootServer(extraEnv = {}) {
  const apiKey = 'ishastra_hardening_admin_key_2026';
  const child = spawn(process.execPath, ['--import', 'tsx/esm', 'server.js'], {
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: '0',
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

  let port;
  for (let i = 0; i < 300 && child.exitCode === null && !port; i += 1) {
    await sleep(100);
    port = output.match(/running on http:\S+:(\d+)/)?.[1];
  }
  assert.ok(port, `Server should start. Output: ${output}`);
  const baseUrl = `http://127.0.0.1:${port}`;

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
    kill() {
      child.kill('SIGKILL');
      return this.exited;
    },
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
