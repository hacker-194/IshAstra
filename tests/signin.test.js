// Who may sign in, and what an administrator can do about a workspace.
import test from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { validateProductionConfig } from '../lib/config.js';
import { boot, startSignIn, startTarget } from './helpers/server.js';

const read = async (api, as) => (await api('GET', '/api/overview', undefined, as)).status;

test('only verified, allowed people can sign in, and a refusal is recorded once', async (t) => {
  const { env, signIn } = await startSignIn(t);
  const { api } = await boot(t, { ...env, ISHASTRA_ALLOWED_DOMAINS: 'corp.test' });
  assert.equal(await read(api, signIn('asha@corp.test')), 200);
  assert.equal(await read(api, signIn('asha@corp.test', { email_verified: false })), 403);
  assert.equal(await read(api, signIn('asha@corp.test', { exp: 1000 })), 401);

  const stranger = signIn('stranger@elsewhere.test');
  const { status, json } = await api('GET', '/api/overview', undefined, stranger);
  assert.equal(status, 403);
  assert.match(json.detail, /no access/);
  await read(api, stranger);
  const refusals = (await api('GET', '/api/audit?limit=50')).json.audit_logs.filter((e) => e.event === 'sign_in_refused' && e.target === 'stranger@elsewhere.test');
  assert.equal(refusals.length, 1);
});

test('unsigned sign-in tokens of the Firebase emulator are refused in production', () => {
  const { errors } = validateProductionConfig({ NODE_ENV: 'production', FIREBASE_AUTH_EMULATOR_HOST: 'localhost:9099' });
  assert.ok(errors.some((e) => e.includes('FIREBASE_AUTH_EMULATOR_HOST')));
});

test('an administrator can change the tier of a workspace, suspend it and let it back in', async (t) => {
  const { env, signIn } = await startSignIn(t);
  const { api } = await boot(t, { ...env, ISHASTRA_ALLOWED_DOMAINS: 'corp.test', ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const asha = signIn('asha@corp.test');
  const tenantId = (await api('GET', '/api/overview', undefined, asha)).json.tenant_id;
  const change = (body, as, id = tenantId) => api('PATCH', `/api/tenants/${id}`, body, as);

  assert.equal((await api('GET', '/api/permits', undefined, asha)).status, 402);
  assert.equal((await change({ tier: 'pro' })).json.tier, 'pro');
  assert.equal((await api('GET', '/api/permits', undefined, asha)).status, 200);
  assert.equal((await change({ tier: 'enterprise' }, asha)).status, 403);
  assert.equal((await change({ tier: 'gold' })).status, 400);
  assert.equal((await change({ status: 'suspended' }, undefined, 'admin')).status, 400);
  assert.equal((await change({ status: 'suspended' }, undefined, 'nobody')).status, 404);

  let reached;
  const requested = new Promise((resolve) => { reached = resolve; });
  const target = await startTarget(t, () => reached()); // never answers
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] }, asha);
  const job = (await api('POST', '/api/assess?async=1', { target: target.url, async: true }, asha)).json;
  await requested;
  assert.equal((await change({ status: 'suspended' })).status, 200);
  assert.equal(await read(api, asha), 403);
  await sleep(100);
  assert.equal((await api('GET', `/api/assess/${job.job_id ?? job.id}`)).json.state, 'cancelled', 'its scans stop as well');
  assert.equal((await change({ status: 'active' })).status, 200);
  assert.equal(await read(api, asha), 200);
});

test('a key can only be revoked by somebody who could have issued it', async (t) => {
  const { api, createKey } = await boot(t);
  const admin = await createKey('admin');
  const approver = await createKey('approver');
  const other = await createKey('operator');
  const revoke = async (id) => (await api('DELETE', `/api/auth/api-keys/${id}`, undefined, approver)).status;
  assert.deepEqual([await revoke(admin.id), await revoke(other.id)], [403, 200]);
});

test('a reset empties the administrator\'s own workspace, not those of customers', async (t) => {
  const { api } = await boot(t);
  await api('POST', '/api/tenants', { tenant_id: 'acme', display_name: 'Acme', tier: 'pro' });
  const acme = { key: (await api('POST', '/api/auth/api-keys', { name: 'k', tenant_id: 'acme', role: 'approver' })).json.api_key };
  for (const as of [undefined, acme]) {
    await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443] }, as);
    await api('POST', '/api/assets', { asset: 'https://app.example.test/' }, as);
  }
  const permit = (await api('POST', '/api/permits', { tester_name: 'Asha', hosts: ['app.example.test'], emergency_contact: 'soc@acme.test' }, acme)).json;
  assert.equal((await api('POST', '/api/workspace/reset')).status, 200);
  assert.equal((await api('GET', '/api/assets', undefined, acme)).json.items.length, 1);
  assert.equal((await api('POST', '/api/permits/verify', { token: permit.token }, acme)).json.valid, true);
  assert.deepEqual((await api('GET', '/api/assets')).json.items.map((a) => a.tenant_id), ['acme']);
});

test('only a Google sign-in counts, not another method of the same Firebase project', async (t) => {
  const { env, signIn } = await startSignIn(t);
  const { api } = await boot(t, { ...env, ISHASTRA_ALLOWED_EMAILS: 'asha@example.test' });
  assert.equal((await api('GET', '/api/overview', undefined, signIn('asha@example.test'))).status, 200);
  for (const provider of ['custom', 'password']) { // whoever owns the project can make these for any address
    const forged = signIn('asha@example.test', { firebase: { sign_in_provider: provider, identities: {} } });
    assert.notEqual((await api('GET', '/api/overview', undefined, forged)).status, 200, provider);
  }
});
