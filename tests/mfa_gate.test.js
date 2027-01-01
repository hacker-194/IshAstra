import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { boot, bootServer, enrolMfa, startSignIn } from './helpers/server.js';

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
  const { apiKey, baseUrl, stop } = await bootServer({ ISHASTRA_REQUIRE_MFA: '1' });

  try {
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
      ['/api/schedules', {}],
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
    await stop();
  }
});

async function bootWithBank(t) {
  const google = await startSignIn(t);
  const { api } = await boot(t, { ...google.env, ISHASTRA_ENTERPRISE: '1', ISHASTRA_ALLOWED_DOMAINS: 'corp.test' });
  const setPeople = (...emails) => api('PATCH', '/api/tenants/bank', { members: Object.fromEntries(emails.map((email) => [email, 'approver'])) });
  await api('POST', '/api/tenants', { tenant_id: 'bank', display_name: 'Bank', tier: 'pro' });
  await setPeople('asha@bank.test', 'bina@bank.test');
  const withCode = (as, code) => ({ ...as, headers: code ? { 'X-MFA-Code': code } : {} });
  return {
    api,
    asha: google.signIn('asha@bank.test'),
    bina: google.signIn('bina@bank.test'),
    setPeople,
    changeScope: async (as, code) => {
      const { status, json } = await api('POST', '/api/scope', { include: ['shop.bank.test'] }, withCode(as, code));
      return json.code ?? status;
    },
    newKey: async (as, role, code) => ({ key: (await api('POST', '/api/auth/api-keys', { name: 'script', role }, withCode(as, code))).json.api_key }),
  };
}

test('each person has their own second factor, and nobody can use or choose the one of somebody else', async (t) => {
  const { api, asha, bina, changeScope, newKey } = await bootWithBank(t);
  const binasKey = await newKey(bina, 'approver');
  assert.equal(await changeScope(bina), 200, 'nobody here has one yet');

  const ashas = await enrolMfa(api, asha);
  assert.equal(await changeScope(asha), 'mfa_code_required');
  for (const [as, code] of [[bina], [bina, ashas.codes[0]], [binasKey]]) assert.equal(await changeScope(as, code), 'mfa_enrollment_required');
  const chosenByKey = await api('POST', '/api/auth/mfa/setup', {}, binasKey);
  assert.equal(chosenByKey.status, 403, 'a stolen key must not choose the second factor of its owner');
  assert.match(chosenByKey.json.detail, /bina@bank\.test/);

  const binas = await enrolMfa(api, bina);
  assert.notEqual(binas.secret, ashas.secret);
  assert.equal(await changeScope(bina, ashas.codes[0]), 'mfa_code_required');
  assert.equal(await changeScope(bina, binas.codes[0]), 200);
  assert.equal(await changeScope(binasKey), 'mfa_code_required');
  assert.equal(await changeScope(binasKey, binas.codes[1]), 200, 'a key needs a code of the person who made it');
  assert.equal(await changeScope(asha, ashas.codes[0]), 200);

  const operator = (await api('GET', '/api/auth/mfa/status', undefined, await newKey(asha, 'operator', ashas.codes[1]))).json;
  assert.equal(operator.required, false, 'nothing asks an operator for a code');
});

test('an administrator resets a lost second factor, and the person sets up a new one', async (t) => {
  const { api, asha, bina, changeScope, setPeople } = await bootWithBank(t);
  const lost = await enrolMfa(api, asha);
  const list = (as) => api('GET', '/api/auth/mfa/people', undefined, as);
  const reset = async (as) => (await api('POST', '/api/auth/mfa/reset', { tenant_id: 'bank', person: 'asha@bank.test' }, as)).status;

  assert.deepEqual([(await list(bina)).status, await reset(bina)], [403, 403]);
  const { people } = (await list()).json;
  assert.deepEqual(people.map((p) => [p.tenant_id, p.person]), [['bank', 'asha@bank.test']]);
  assert.doesNotMatch(JSON.stringify(people), /secret|recovery/);

  assert.deepEqual([await reset(), await reset()], [200, 404]);
  const [entry] = (await api('GET', '/api/audit')).json.audit_logs.filter((e) => e.event === 'mfa_reset');
  assert.deepEqual([entry.target, entry.tenant_id], ['asha@bank.test', 'bank']);
  await api('POST', '/api/auth/mfa/disable', {}, asha);
  assert.equal(await changeScope(asha, lost.codes[0]), 'mfa_enrollment_required', 'the workspace stays protected');

  const { codes } = await enrolMfa(api, asha);
  assert.equal(await changeScope(asha, lost.codes[0]), 'mfa_code_required');
  assert.equal(await changeScope(asha, codes[0]), 200);

  await setPeople('bina@bank.test');
  assert.deepEqual((await list()).json.people, [], 'who leaves the workspace leaves nothing behind');
  assert.equal(await changeScope(bina), 'mfa_enrollment_required');
});

test('whoever switches off their own second factor leaves the others protected', async (t) => {
  const { api, asha, bina, changeScope } = await bootWithBank(t);
  const switchOff = async (as, code) => (await api('POST', '/api/auth/mfa/disable', { code }, as)).status;
  const [ashas, binas] = [await enrolMfa(api, asha), await enrolMfa(api, bina)];

  assert.deepEqual([await switchOff(asha), await switchOff(asha, binas.codes[0]), await switchOff(asha, ashas.codes[0])], [403, 403, 200]);
  assert.deepEqual([await changeScope(asha), await changeScope(bina)], ['mfa_enrollment_required', 'mfa_code_required']);
  assert.equal(await switchOff(bina, binas.codes[0]), 200);
  assert.deepEqual([await changeScope(asha), await changeScope(bina)], [200, 200], 'nobody here has one any more');
});

test('a key made by a key that was revoked later cannot act without a code', async (t) => {
  const { api, createKey } = await boot(t);
  const maker = await createKey('approver');
  const withCode = (as, code) => ({ ...as, headers: { 'X-MFA-Code': code } });
  const [admins, makers] = [await enrolMfa(api), await enrolMfa(api, maker)];
  const { api_key: key } = (await api('POST', '/api/auth/api-keys', { name: 'second', role: 'approver' }, withCode(maker, makers.codes[0]))).json;
  assert.equal((await api('DELETE', `/api/auth/api-keys/${maker.id}`, undefined, withCode({}, admins.codes[0]))).status, 200);

  assert.equal((await api('POST', '/api/scope', { include: ['a.example.test'] }, { key })).json.code, 'mfa_enrollment_required');
  assert.deepEqual((await api('GET', '/api/auth/mfa/people')).json.people.map((p) => p.person), ['master-key']);
});
