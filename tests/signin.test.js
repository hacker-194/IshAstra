import test from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { validateProductionConfig } from '../lib/config.js';
import { createSignIn } from '../lib/sign_in.js';
import { boot, startSignIn, startTarget } from './helpers/server.js';

const read = async (api, as) => (await api('GET', '/api/overview', undefined, as)).status;

test('only verified, allowed people can sign in, and a refusal is recorded once', async (t) => {
  const { env, signIn } = await startSignIn(t);
  const { api } = await boot(t, { ...env, ISHASTRA_ALLOWED_DOMAINS: 'corp.test' });
  assert.equal(await read(api, signIn('asha@corp.test')), 200);
  assert.equal(await read(api, signIn('asha@corp.test', { email_verified: false })), 403);
  assert.equal(await read(api, signIn('asha@corp.test', { exp: 1000 })), 401);
  const ago = (seconds) => Math.floor(Date.now() / 1000) - seconds;
  for (const [claims, reason] of [[{ iat: ago(700) }, /not renewed for ten minutes/], [{ auth_time: ago(44_000) }, /more than 12 hours ago.*sign in again/]]) {
    const { status, json } = await api('GET', '/api/overview', undefined, signIn('asha@corp.test', claims));
    assert.equal(status, 401);
    assert.match(json.detail, reason);
  }

  const stranger = signIn('stranger@elsewhere.test');
  const { status, json } = await api('GET', '/api/overview', undefined, stranger);
  assert.equal(status, 403);
  assert.match(json.detail, /no access/);
  await read(api, stranger);
  const refusals = (await api('GET', '/api/audit?limit=50')).json.audit_logs.filter((e) => e.event === 'sign_in_refused' && e.target !== 'asha-corp-test');
  assert.deepEqual(refusals.map((e) => e.target), ['stranger@elsewhere.test'], 'a sign-in that has ended is no refusal');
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
  const target = await startTarget(t, () => reached());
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
  for (const provider of ['custom', 'password']) {
    const forged = signIn('asha@example.test', { firebase: { sign_in_provider: provider, identities: {} } });
    assert.notEqual((await api('GET', '/api/overview', undefined, forged)).status, 200, provider);
  }
});

async function bootWithBank(t, env = {}) {
  const google = await startSignIn(t);
  const { api } = await boot(t, { ...google.env, ISHASTRA_ENTERPRISE: '1', ISHASTRA_ALLOWED_DOMAINS: 'corp.test', ISHASTRA_ADMIN_EMAILS: 'boss@corp.test', ...env });
  assert.equal((await api('POST', '/api/tenants', { tenant_id: 'bank', display_name: 'Bank', tier: 'pro' })).status, 201);
  return { api, signIn: google.signIn, change: (body, as, id = 'bank') => api('PATCH', `/api/tenants/${id}`, body, as) };
}

test('the people of one customer share a workspace, each with their own role', async (t) => {
  const { api, signIn, change } = await bootWithBank(t);
  const [asha, bina] = [signIn('Asha@bank.test'), signIn('bina@bank.test')];
  assert.equal(await read(api, asha), 403, 'nobody named them yet');

  const saved = await change({ members: { ' Asha@Bank.test ': 'approver', 'bina@bank.test': 'viewer' } });
  assert.deepEqual([saved.status, saved.json.members], [200, { 'asha@bank.test': 'approver', 'bina@bank.test': 'viewer' }]);
  assert.equal((await api('GET', '/api/overview', undefined, asha)).json.tenant_id, 'bank');
  assert.equal((await api('POST', '/api/assets', { asset: 'https://shop.bank.test/' }, asha)).status, 201);
  assert.deepEqual((await api('GET', '/api/assets', undefined, bina)).json.items.map((a) => a.asset), ['https://shop.bank.test/']);
  assert.equal((await api('POST', '/api/assets', { asset: 'https://other.bank.test/' }, bina)).status, 403, 'a viewer only reads');

  assert.equal((await change({ tier: 'enterprise' })).json.members['bina@bank.test'], 'viewer', 'another change keeps the people');
  assert.equal((await change({ members: { 'asha@bank.test': 'approver' } })).status, 200);
  assert.deepEqual([await read(api, asha), await read(api, bina)], [200, 403], 'who is removed loses access at once');
  assert.equal((await change({ status: 'suspended' })).status, 200);
  assert.equal(await read(api, asha), 403);
});

test('only an administrator names the people of a workspace, and nobody is in two', async (t) => {
  const { api, signIn, change } = await bootWithBank(t);
  const [asha, carl] = [signIn('asha@bank.test'), signIn('carl@corp.test')];
  assert.equal((await change({ members: { 'asha@bank.test': 'approver' } })).status, 200);
  const own = (await api('GET', '/api/overview', undefined, carl)).json.tenant_id;
  assert.equal((await change({ members: { 'asha@bank.test': 'viewer' } }, carl, own)).status, 403);
  assert.equal((await change({ members: { 'asha@bank.test': 'viewer' } }, undefined, own)).status, 409);
  for (const members of [{ 'bina@bank.test': 'admin' }, { 'bina@bank.test': 'boss' }, { bina: 'viewer' }, { 'boss@corp.test': 'viewer' }, ['bina@bank.test'], 'bina@bank.test', null]) {
    assert.equal((await change({ members })).status, 400, JSON.stringify(members));
  }
  assert.equal((await api('GET', '/api/tenants', undefined, asha)).json.items.length, 1, 'refused changes change nothing');
});

test('two people of a customer can give each other the independent approval', async (t) => {
  const { api, signIn, change } = await bootWithBank(t, { ISHASTRA_REQUIRE_APPROVAL: '1', ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '1' });
  const [asha, bina] = [signIn('asha@bank.test'), signIn('bina@bank.test')];
  await change({ members: { 'asha@bank.test': 'approver', 'bina@bank.test': 'approver' } });
  assert.equal((await api('POST', '/api/scope', { include: ['shop.bank.test'] }, asha)).status, 200);
  const { json: { id } } = await api('POST', '/api/approvals', { approver_email: 'bina@bank.test', expires_at: new Date(Date.now() + 3600_000).toISOString(), targets: ['shop.bank.test'] }, asha);
  const decide = async (as) => (await api('POST', `/api/approvals/${id}/decide`, { decision: 'approve' }, as)).status;
  assert.deepEqual([await decide(asha), await decide(bina)], [403, 200]);
});

test('a customer who leaves can be deleted with all records, and nobody else loses any', async (t) => {
  const { api, signIn, change } = await bootWithBank(t);
  const asha = signIn('asha@bank.test');
  const remove = async (id, as) => (await api('DELETE', `/api/tenants/${id}`, undefined, as)).status;
  await change({ members: { 'asha@bank.test': 'approver' } });
  const { key } = (await api('POST', '/api/auth/api-keys', { name: 'k', role: 'operator' }, asha)).json;
  for (const as of [undefined, asha]) {
    await api('POST', '/api/scope', { include: ['shop.bank.test'], allowed_ports: [443] }, as);
    await api('POST', '/api/assets', { asset: 'https://shop.bank.test/' }, as);
  }
  const permit = (await api('POST', '/api/permits', { tester_name: 'Asha', hosts: ['shop.bank.test'], emergency_contact: 'soc@bank.test' }, asha)).json;
  await api('POST', '/api/auth/mfa/setup', {}, asha);
  const auditorLink = (await api('POST', '/api/controls/auditor/link', {}, asha)).json.link;
  assert.equal((await fetch(auditorLink)).status, 200);

  assert.deepEqual([await remove('bank', asha), await remove('admin'), await remove('nobody')], [403, 400, 404]);
  assert.equal(await remove('bank'), 409, 'an active workspace must be suspended first');
  await change({ status: 'suspended' });
  assert.equal(await remove('bank'), 200);

  assert.deepEqual([await read(api, { key }), await read(api, asha)], [401, 403]);
  assert.equal((await api('POST', '/api/permits/verify', { token: permit.token })).json.valid, false);
  assert.deepEqual((await api('GET', '/api/assets')).json.items.map((a) => a.tenant_id), ['admin']);
  assert.deepEqual((await api('GET', '/api/tenants')).json.items.map((w) => w.tenant_id), ['admin']);
  assert.ok((await api('GET', '/api/audit?event=tenant_deleted')).json.audit_logs.some((entry) => entry.target === 'bank'));
  assert.equal((await api('GET', '/api/audit/verify')).json.valid, true);

  assert.equal((await fetch(auditorLink)).status, 403);
  assert.deepEqual([await remove('bank'), (await change({ status: 'active' })).status], [404, 404]);
  assert.equal((await api('POST', '/api/tenants', { tenant_id: 'bank', display_name: 'Another bank' })).status, 409, 'a new customer must not get the audit entries and links of the old one');
});

test('a person whose own workspace was deleted does not get back in by signing in again', async (t) => {
  const { api, signIn, change } = await bootWithBank(t);
  const carl = signIn('carl@corp.test');
  const own = (await api('GET', '/api/overview', undefined, carl)).json.tenant_id;
  await change({ status: 'suspended' }, undefined, own);
  assert.equal((await api('DELETE', `/api/tenants/${own}`)).status, 200);
  assert.equal(await read(api, carl), 403);
  await change({ members: { 'carl@corp.test': 'viewer' } });
  assert.equal((await api('GET', '/api/overview', undefined, carl)).json.tenant_id, 'bank', 'an administrator can let them into another one');
});

test('the sign-in rules decide alone who enters which workspace', async () => {
  const sha256Hex = (text) => `hash of ${text}`;
  const key = (id, more) => [id, { id, active: true, secret_hash: sha256Hex(id), tenant_id: 'team', role: 'viewer', last_used: Infinity, ...more }];
  const tenants = new Map([
    ['admin', { tenant_id: 'admin', active: true, status: 'active', admin: true }],
    ['team', { tenant_id: 'team', active: true, status: 'active', owner_email: 'owner@a.test', members: { 'viewer@a.test': 'viewer', 'approver@a.test': 'approver' } }],
    ['closed', { tenant_id: 'closed', active: false, status: 'suspended', owner_email: 'closed@a.test' }],
  ]);
  const people = { owner: 'owner@a.test', viewer: 'viewer@a.test', stranger: 'x@elsewhere.test', admin: 'boss@elsewhere.test' };
  const times = { 'old token': { iat: 99_399 }, 'old sign-in': { auth_time: 56_799 }, 'token without a time': { iat: undefined }, 'sign-in without a time': { auth_time: undefined } };
  const { resolveTenant } = createSignIn({
    adminAuth: { verifyIdToken: async (token) => {
      if (token === 'google is away') throw new Error('Error fetching public keys');
      if (!people[token] && !times[token]) throw new Error('bad token');
      return { uid: token, email: people[token] ?? people.viewer, email_verified: true, iat: 99_400, auth_time: 56_800, ...times[token], firebase: { sign_in_provider: 'google.com' } };
    } },
    ADMIN_FIREBASE_EMAILS: new Set([people.admin]),
    apiKeys: new Map([key('viewer key'), key('revoked', { active: false }), key('of a viewer', { created_by: 'viewer@a.test' }), key('of the owner', { created_by: 'owner@a.test' }), key('suspended', { tenant_id: 'closed' }), key('orphan', { tenant_id: 'gone' })]),
    CONFIGURED_API_KEY: 'master',
    DEFAULT_TENANT_ID: 'admin',
    dbActive: false,
    deletedTenants: new Map(),
    env: { ISHASTRA_ALLOWED_DOMAINS: 'a.test' },
    nowEpoch: () => 100_000,
    platformSettings: {},
    sha256Hex,
    tenants,
  });
  const enter = async (token) => {
    const result = await resolveTenant({ get: (name) => (name === 'authorization' && token ? `Bearer ${token}` : undefined) });
    return result && (result.expired ? 'expired' : result.refused ? 'refused' : `${result.tenant.tenant_id} as ${result.role}`);
  };
  const expected = {
    master: 'admin as admin', 'viewer key': 'team as viewer', revoked: null, 'of a viewer': 'refused', 'of the owner': 'team as viewer',
    suspended: 'refused', orphan: null, viewer: 'team as viewer', stranger: 'refused', admin: 'admin as admin', nonsense: null, '': null,
    'old token': 'expired', 'old sign-in': 'expired', 'token without a time': 'expired', 'sign-in without a time': 'expired',
  };
  for (const [token, result] of Object.entries(expected)) assert.equal(await enter(token), result, token || 'without a token');
  await assert.rejects(enter('google is away'), /public keys/, 'an outage must not look like a wrong password');
});
