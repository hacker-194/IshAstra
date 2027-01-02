import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeTotpCode } from '../../lib/mfa.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export const totpNow = (secret) => computeTotpCode(secret, Math.floor(Date.now() / 30_000));
export const totpNext = (secret) => computeTotpCode(secret, Math.floor(Date.now() / 30_000) + 1);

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
    }
  }
  throw new Error('No free local port found');
}

export async function startLocalServer(handler = (_req, res) => res.end('ok')) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, port, baseUrl: `http://127.0.0.1:${port}` };
}

export async function startTarget(t, handler = (_req, res) => res.end('ok')) {
  const target = http.createServer(handler);
  do {
    if (target.listening) await new Promise((resolve) => target.close(resolve));
    await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  } while (String(target.address().port).endsWith('443'));
  t.after(() => { target.close(); target.closeAllConnections(); });
  const { port } = target.address();
  return { url: `http://127.0.0.1:${port}/`, port };
}

// Nobody trusts this certificate. With `file` a test can change that.
export function createCertificate(t, host = 'localhost') {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-tls-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const [key, file] = ['key.pem', 'cert.pem'].map((name) => path.join(dir, name));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', `/CN=${host}`, '-addext', `subjectAltName=DNS:${host}`, '-keyout', key, '-out', file], { stdio: 'ignore' });
  return { key: readFileSync(key), cert: readFileSync(file), file };
}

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

// The scanner in a process of its own, as Docker Compose runs it.
export async function startScanner(env = {}) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-scanner-'));
  const socket = path.join(dir, 'scanner.sock');
  const script = fileURLToPath(new URL('../../scripts/scanner.mjs', import.meta.url));
  let child;
  let exited;
  const end = (signal) => { child.kill(signal); return exited; };
  const scanner = {
    socket,
    async start() {
      child = spawn(process.execPath, [script], { env: { ...env, ISHASTRA_SCANNER_SOCKET: socket }, stdio: ['ignore', 'pipe', 'inherit'] });
      exited = once(child, 'exit');
      for await (const text of child.stdout) if (String(text).includes('ready')) break;
      child.stdout.resume();
    },
    kill: () => end('SIGKILL'),
    async stop() {
      await end('SIGTERM');
      rmSync(dir, { recursive: true });
    },
  };
  await scanner.start();
  assert.ok(existsSync(socket), 'The scanner should start');
  return scanner;
}

export async function bootServer(extraEnv = {}) {
  const apiKey = 'ishastra_hardening_admin_key_2026';
  const scanner = { ...process.env, ...extraEnv }.ISHASTRA_TEST_SCANNER === '1' && await startScanner({ ...process.env, ...extraEnv });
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
      ISHASTRA_ENTERPRISE: '1',
      ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '0',
      ISHASTRA_SCOPE_FILE: '',
      ISHASTRA_JOB_QUEUE_FILE: 'off',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
      ...(scanner && { ISHASTRA_SCANNER_SOCKET: scanner.socket }),
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const exited = once(child, 'exit').then(async ([code]) => {
    if (scanner) await scanner.stop();
    return code;
  });
  let output = '';
  child.stdout.on('data', (d) => { output += d; });
  child.stderr.on('data', (d) => { output += d; });

  let port;
  for (let i = 0; i < 300 && child.exitCode === null && !port; i += 1) {
    await sleep(100);
    port = output.match(/running on http:\/\/[^\s"]+:(\d+)/)?.[1];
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
    apiKey,
    baseUrl,
    getOutput: () => output,
    async createKey(role) {
      const created = await api('POST', '/api/auth/api-keys', { name: `${role}-key`, role });
      assert.equal(created.status, 201);
      return { key: created.json.api_key, id: created.json.id };
    },
    exited,
    kill(signal = 'SIGKILL') {
      child.kill(signal);
      return exited;
    },
    stop() {
      child.kill('SIGTERM');
      return exited;
    },
  };
}

export async function enrolMfa(api, as) {
  const { secret } = (await api('POST', '/api/auth/mfa/setup', {}, as)).json;
  const { recovery_codes: codes } = (await api('POST', '/api/auth/mfa/enable', { code: totpNow(secret) }, as)).json;
  return { secret, codes };
}

export async function boot(t, env) {
  const server = await bootServer(env);
  t.after(() => server.stop());
  return server;
}
