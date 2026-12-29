import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { spawn, spawnSync } from 'node:child_process';
import { REQUIRED_SECRETS, REQUIRED_SQL_VARS, envInt, sqlSslOptions, trustProxySetting, validateProductionConfig } from '../lib/config.js';
import { boot, bootServer, freePort, startTarget } from './helpers/server.js';

function strongEnv() {
  const env = {
    ...process.env,
    NODE_ENV: 'production',
    ISHASTRA_ALLOWED_DOMAINS: 'pilot.example.com',
    ISHASTRA_REQUIRE_MFA: '1',
    ISHASTRA_REQUIRE_APPROVAL: '1',
    ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '1',
    ISHASTRA_TRUST_PROXY: '1',
    ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '0',
    ISHASTRA_RATE_LIMIT_DISABLED: '0',
    ISHASTRA_ERROR_WEBHOOK_URL: '',
    FIREBASE_AUTH_EMULATOR_HOST: '',
    ISHASTRA_PUBLIC_URL: 'https://security.example.com',
  };
  REQUIRED_SECRETS.forEach((name, i) => { env[name] = `${String(i + 1).repeat(8)}a1b2c3d4e5f6a7b8`; });
  for (const name of REQUIRED_SQL_VARS) env[name] = `test-${name.toLowerCase()}`;
  return env;
}

test('envInt clamps operator-tuned limits and falls back safely', () => {
  assert.equal(envInt('X', 4, 1, 64, {}), 4, 'absent -> default');
  assert.equal(envInt('X', 4, 1, 64, { X: 'nonsense' }), 4, 'invalid -> default');
  assert.equal(envInt('X', 4, 1, 64, { X: '8' }), 8, 'valid passes through');
  assert.equal(envInt('X', 4, 1, 64, { X: '0' }), 1, 'clamped up to min (limit never disabled)');
  assert.equal(envInt('X', 4, 1, 64, { X: '9999' }), 64, 'clamped down to max');
});

test('Production config validation rejects missing secrets and in-memory storage', () => {
  const bad = validateProductionConfig({ NODE_ENV: 'production' });
  assert.equal(bad.ok, false);
  for (const name of REQUIRED_SECRETS) {
    assert.ok(bad.errors.some((e) => e.includes(name)), `missing error for ${name}`);
  }
  assert.ok(bad.errors.some((e) => e.includes('SQL_HOST')));
  assert.ok(bad.errors.some((e) => e.includes('ISHASTRA_ALLOWED_EMAILS')));

  const short = validateProductionConfig({ ...strongEnv(), ISHASTRA_API_KEY: 'short' });
  assert.equal(short.ok, false);
  assert.ok(short.errors.some((e) => e.includes('at least 16 characters')));

  const demo = validateProductionConfig({ ...strongEnv(), ISHASTRA_BUNDLE_SECRET: 'change-me-demo-bundle-secret' });
  assert.equal(demo.ok, false);
  assert.ok(demo.errors.some((e) => e.includes('placeholder')));

  const good = validateProductionConfig(strongEnv());
  assert.equal(good.ok, true);
  assert.equal(good.errors.length, 0);
  assert.deepEqual(good.warnings, []);

  const reused = validateProductionConfig({ ...strongEnv(), ISHASTRA_BUNDLE_SECRET: strongEnv().ISHASTRA_API_KEY });
  assert.equal(reused.ok, false);
  assert.ok(reused.errors.some((e) => /same value/.test(e)));

  const weakDefaults = validateProductionConfig({ ...strongEnv(), ISHASTRA_REQUIRE_MFA: '', ISHASTRA_REQUIRE_APPROVAL: '', ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '' });
  assert.equal(weakDefaults.ok, true);
  assert.ok(weakDefaults.warnings.some((w) => w.includes('ISHASTRA_REQUIRE_MFA')));
  assert.ok(weakDefaults.warnings.some((w) => w.includes('ISHASTRA_REQUIRE_APPROVAL')));

  const badProxy = validateProductionConfig({ ...strongEnv(), ISHASTRA_TRUST_PROXY: 'front-door' });
  assert.equal(badProxy.ok, false);
  assert.ok(badProxy.errors.some((e) => e.includes('ISHASTRA_TRUST_PROXY')));

  const noPublicUrl = validateProductionConfig({ ...strongEnv(), ISHASTRA_PUBLIC_URL: '' });
  assert.equal(noPublicUrl.ok, true);
  assert.ok(noPublicUrl.warnings.some((w) => w.includes('ISHASTRA_PUBLIC_URL')));
  for (const value of ['http://security.example.com', 'https://security.example.com/app', 'security.example.com']) {
    assert.equal(validateProductionConfig({ ...strongEnv(), ISHASTRA_PUBLIC_URL: value }).ok, false, value);
  }

  const dev = validateProductionConfig({ NODE_ENV: 'development' });
  assert.equal(dev.ok, true);
  assert.ok(dev.warnings.length > 0);
});

test('trust proxy setting accepts a hop count and refuses to trust forwarding headers when off', () => {
  assert.equal(trustProxySetting({}), 1);
  assert.equal(trustProxySetting({ ISHASTRA_TRUST_PROXY: '2' }), 2);
  assert.equal(trustProxySetting({ ISHASTRA_TRUST_PROXY: 'off' }), false);
  assert.equal(trustProxySetting({ ISHASTRA_TRUST_PROXY: '0' }), false);
  assert.equal(trustProxySetting({ ISHASTRA_TRUST_PROXY: '99' }), 1);
});

test('A server that lets everybody in can be reached only from its own computer', async (t) => {
  assert.match((await boot(t, { ISHASTRA_API_KEY: '' })).getOutput(), /running on http:\/\/127\.0\.0\.1:/);
  assert.match((await boot(t)).getOutput(), /running on http:\/\/0\.0\.0\.0:/);
});

test('A server that lets everybody in refuses requests of other websites', async (t) => {
  const { baseUrl } = await boot(t, { ISHASTRA_API_KEY: '' });
  const { port } = new URL(baseUrl);
  const send = (method, path, headers = {}) => new Promise((resolve, reject) => {
    http.request(baseUrl + path, { method, headers }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject).end();
  });
  const reset = (headers) => send('POST', '/api/workspace/reset', headers);
  assert.equal(await reset({ Origin: 'https://other.example.test' }), 403);
  assert.equal(await reset({ Origin: 'null' }), 403, 'a page that hides its address');
  assert.equal(await reset({ Origin: `http://127.0.0.1:${Number(port) + 1}` }), 403, 'another program on this computer');
  assert.equal(await send('GET', '/api/settings', { Host: `rebind.example.test:${port}` }), 403, 'a foreign name that points to this computer');

  for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]) {
    assert.equal(await reset({ Host: host, Origin: `http://${host}` }), 200, `the dashboard under ${host}`);
  }
  assert.equal(await reset(), 200, 'a script on this computer');
});

test('Server says why it stops when its port is in use', async (t) => {
  const { port } = await startTarget(t);
  await assert.rejects(bootServer({ PORT: String(port) }), ({ message }) => {
    assert.match(message, /Cannot listen on \S+: .*EADDRINUSE/);
    assert.doesNotMatch(message, /running on|TypeError/);
    return true;
  });
});

test('Server refuses to start in production when required config is missing', async () => {
  const port = await freePort();
  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      NODE_ENV: 'production',
      PORT: port,
      ISHASTRA_API_KEY: '',
      ISHASTRA_AUDIT_HMAC_KEY: '',
      ISHASTRA_BUNDLE_SECRET: '',
      ISHASTRA_PASSPORT_SECRET: '',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
      ISHASTRA_NO_LISTEN: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
  const result = await new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      resolve({ code: 'timeout' });
    }, 10000);
    child.on('exit', (code) => {
      clearTimeout(timer);
      resolve({ code });
    });
  });
  assert.notEqual(result.code, 0);
  assert.notEqual(result.code, 'timeout', 'server should fail fast, not hang');
  assert.match(stderr, /Refusing to start in production/);
});

test('TLS to the database is on unless it is switched off', () => {
  for (const SQL_SSL of ['', '0', 'false', 'off', 'disable']) assert.equal(sqlSslOptions({ SQL_SSL }), undefined);
  for (const SQL_SSL of ['1', 'true', 'require', 'verify-full']) assert.deepEqual(sqlSslOptions({ SQL_SSL }), { rejectUnauthorized: true });
  for (const flag of ['0', 'false']) assert.deepEqual(sqlSslOptions({ SQL_SSL: '1', SQL_SSL_REJECT_UNAUTHORIZED: flag }), { rejectUnauthorized: false });
});

test('a private certificate authority of the database works from .env too, where Node does not read it', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-ca-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const file = path.join(dir, 'ca.crt');
  fs.writeFileSync(file, 'private authority');
  const { ca, rejectUnauthorized } = sqlSslOptions({ SQL_SSL: '1', NODE_EXTRA_CA_CERTS: file });
  assert.equal(rejectUnauthorized, true);
  assert.deepEqual(ca, [...tls.rootCertificates, 'private authority']);
  assert.throws(() => sqlSslOptions({ SQL_SSL: '1', NODE_EXTRA_CA_CERTS: path.join(dir, 'missing.crt') }), /NODE_EXTRA_CA_CERTS.*missing\.crt/);
  assert.equal(sqlSslOptions({ SQL_SSL: '0', NODE_EXTRA_CA_CERTS: file }), undefined);
});

test('.env is read from the project folder, not from the folder a command starts in', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-env-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  fs.mkdirSync(path.join(dir, 'app/lib'), { recursive: true });
  fs.copyFileSync('lib/env.js', path.join(dir, 'app/lib/env.mjs'));
  fs.writeFileSync(path.join(dir, 'app/.env'), 'ISHASTRA_PROBE=project');
  fs.writeFileSync(path.join(dir, '.env'), 'ISHASTRA_PROBE=elsewhere');
  const load = () => spawnSync(process.execPath, [
    '--input-type=module', '-e', "await import('./app/lib/env.mjs'); console.log(process.env.ISHASTRA_PROBE);",
  ], { cwd: dir, encoding: 'utf8', env: { ...process.env, NODE_ENV: '' } });
  assert.equal(load().stdout, 'project\n');

  fs.rmSync(path.join(dir, 'app/.env'));
  assert.equal(load().stderr, '', 'a missing .env is fine');
  fs.mkdirSync(path.join(dir, 'app/.env'));
  assert.match(load().stderr, /\.env exists but cannot be read/);
});
