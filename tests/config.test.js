import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { REQUIRED_SECRETS, REQUIRED_SQL_VARS, validateProductionConfig } from '../lib/config.js';

function strongEnv() {
  const env = { ...process.env, NODE_ENV: 'production', ISHASTRA_ALLOWED_DOMAINS: 'pilot.example.com' };
  const value = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';
  for (const name of REQUIRED_SECRETS) env[name] = value;
  for (const name of REQUIRED_SQL_VARS) env[name] = `test-${name.toLowerCase()}`;
  return env;
}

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

  const dev = validateProductionConfig({ NODE_ENV: 'development' });
  assert.equal(dev.ok, true);
  assert.ok(dev.warnings.length > 0);
});

test('Server refuses to start in production when required config is missing', async () => {
  const port = String(4100 + Math.floor(Math.random() * 300));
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
