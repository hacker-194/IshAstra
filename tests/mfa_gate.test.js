import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { freePort } from './helpers/server.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function base32Decode(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of String(secret).toUpperCase().replace(/=+$/, '')) {
    const index = alphabet.indexOf(char);
    if (index < 0) continue;
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function totp(secret, stepsAhead = 0) {
  const counter = Math.floor(Date.now() / 1000 / 30) + stepsAhead;
  const buffer = Buffer.alloc(8);
  buffer.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buffer.writeUInt32BE(counter >>> 0, 4);
  const digest = crypto.createHmac('sha1', base32Decode(secret)).update(buffer).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const number = ((digest[offset] & 0x7f) << 24)
    | (digest[offset + 1] << 16)
    | (digest[offset + 2] << 8)
    | digest[offset + 3];
  return String(number % 1_000_000).padStart(6, '0');
}

test('MFA-required mode blocks privileged actions until enrollment and accepts a valid TOTP code', async () => {
  const port = await freePort();
  const apiKey = 'ishastra_test_mfa_gate_key_2026';
  const baseUrl = `http://127.0.0.1:${port}`;

  const child = spawn('./node_modules/.bin/tsx', ['server.js'], {
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: port,
      ISHASTRA_API_KEY: apiKey,
      ISHASTRA_RATE_LIMIT_DISABLED: '1',
      ISHASTRA_REQUIRE_MFA: '1',
      SQL_HOST: '',
      SQL_DB_NAME: '',
      SQL_USER: '',
      SQL_PASSWORD: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    let healthy = false;
    for (let i = 0; i < 200; i += 1) {
      try {
        if ((await fetch(`${baseUrl}/api/health`)).ok) {
          healthy = true;
          break;
        }
      } catch {
        // retry until booted
      }
      await sleep(150);
    }
    assert.equal(healthy, true, 'Test server should become healthy');

    const headers = {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    };

    const status = await (await fetch(`${baseUrl}/api/auth/mfa/status`, { headers })).json();
    assert.equal(status.required, true);
    assert.equal(status.enabled, false);

    const denied = await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ name: 'blocked-key', role: 'operator' }),
    });
    assert.equal(denied.status, 403);
    assert.match((await denied.json()).detail, /enrollment/i);

    for (const [path, body] of [
      ['/api/tenants', { tenant_id: 'blocked-tenant', tier: 'free' }],
      ['/api/schedules/run', {}],
    ]) {
      const res = await fetch(`${baseUrl}${path}`, { method: 'POST', headers, body: JSON.stringify(body) });
      assert.equal(res.status, 403, `${path} must require MFA enrollment`);
    }

    const setupRes = await fetch(`${baseUrl}/api/auth/mfa/setup`, { method: 'POST', headers });
    assert.equal(setupRes.status, 200);
    const setup = await setupRes.json();
    assert.ok(setup.secret);
    assert.match(setup.otpauth_uri, /^otpauth:\/\/totp\//);

    const code = totp(setup.secret);
    const enableRes = await fetch(`${baseUrl}/api/auth/mfa/enable`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ code }),
    });
    assert.equal(enableRes.status, 200);
    const enabled = await enableRes.json();
    assert.equal(enabled.enabled, true);
    assert.ok(Array.isArray(enabled.recovery_codes) && enabled.recovery_codes.length === 8);

    const allowed = await fetch(`${baseUrl}/api/auth/api-keys`, {
      method: 'POST',
      headers: { ...headers, 'x-mfa-code': totp(setup.secret, 1) },
      body: JSON.stringify({ name: 'allowed-key', role: 'operator' }),
    });
    assert.equal(allowed.status, 201);
    const created = await allowed.json();
    assert.ok(created.key?.startsWith('ishastra_'));
  } finally {
    child.kill('SIGTERM');
    await sleep(100);
  }
});
