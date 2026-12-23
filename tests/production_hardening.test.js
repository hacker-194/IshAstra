import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { bootServer, totpNow } from './helpers/server.js';

async function boot(t, env) {
  const server = await bootServer(env);
  t.after(() => server.stop());
  return server;
}

// A second customer workspace, seen through its own approver key
async function addWorkspace(api, tenantId) {
  assert.equal((await api('POST', '/api/tenants', { tenant_id: tenantId, display_name: tenantId })).status, 201);
  const created = await api('POST', '/api/auth/api-keys', { name: `${tenantId} key`, tenant_id: tenantId, role: 'approver' });
  assert.equal(created.status, 201);
  return { key: created.json.api_key };
}

test('viewer keys cannot change anything on any route', async (t) => {
  const { api, createKey } = await boot(t);
  const { key } = await createKey('viewer');
  const sources = ['server.js', ...readdirSync('routes').map((file) => `routes/${file}`)];
  const writeRoutes = sources.flatMap((file) =>
    [...readFileSync(file, 'utf8').matchAll(/app\.(post|put|patch|delete)\(\s*'([^']+)'/g)]);
  assert.ok(writeRoutes.length > 50, 'the route search still matches the source');

  const allowed = [];
  for (const [, method, path] of writeRoutes) {
    const { status } = await api(method.toUpperCase(), path.replace(/:\w+/g, 'some-id'), {}, { key });
    if (status !== 403) allowed.push(path);
  }
  assert.deepEqual(allowed.sort(), [
    '/api/compliance/packs/load',
    '/api/controls/auditor/verify',
    '/api/evidence/verify',
    '/api/passports/verify',
    '/api/permits/verify',
    '/api/reports/executive/verify',
    '/api/scope/check',
    '/auth/logout',
  ], 'only calls that compute an answer');
});

test('an API key cannot approve its own request when an independent approver is required', async (t) => {
  const { api, createKey } = await boot(t, { ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '1' });
  const requester = await createKey('approver');
  const approver = await createKey('approver');
  const request = await api('POST', '/api/approvals', {
    approver_email: 'ciso@customer.test',
    targets: ['app.example.test'],
    expires_at: new Date(Date.now() + 3600_000).toISOString(),
  }, { key: requester.key });
  assert.equal(request.status, 201);
  const decide = ({ key }) => api('POST', `/api/approvals/${request.json.id}/decide`,
    { decision: 'approve', approver_email: 'ciso@customer.test' }, { key });

  assert.equal((await decide(requester)).status, 403);
  const decided = await decide(approver);
  assert.equal(decided.status, 200);
  assert.equal(decided.json.decided_by, approver.id, 'records who decided, not whom they claim to be');
});

test('audit entries name the credential that acted', async (t) => {
  const { api, createKey } = await boot(t);
  const { key, id } = await createKey('operator');
  assert.equal((await api('POST', '/api/assets', { asset: 'https://a.example.test/' }, { key })).status, 201);
  const [newest] = (await api('GET', '/api/audit')).json.audit_logs;
  assert.deepEqual([newest.target, newest.actor_uid], ['https://a.example.test/', id]);
});

test('MFA cannot be replaced, switched off or guessed with only an API key', async (t) => {
  const { api, createKey } = await boot(t);
  const operator = await createKey('operator');
  const approver = await createKey('approver');
  const makeKey = (code, key) => api('POST', '/api/auth/api-keys', { name: 'new key' }, { key, headers: code && { 'X-MFA-Code': code } });

  assert.equal((await api('POST', '/api/auth/mfa/setup', {}, { key: operator.key })).status, 403, 'operators cannot enroll the workspace');
  const { secret } = (await api('POST', '/api/auth/mfa/setup')).json;
  const enrolled = await api('POST', '/api/auth/mfa/enable', { code: totpNow(secret) });
  assert.equal(enrolled.status, 200);
  assert.equal((await api('PATCH', '/api/settings', { mfa_required: true })).status, 200);

  assert.equal((await api('POST', '/api/auth/mfa/setup')).status, 409, 'a new secret needs MFA disabled first');
  assert.equal((await api('PATCH', '/api/settings', { mfa_required: false })).status, 403);
  assert.equal((await api('GET', '/api/settings')).json.mfa_required, true);

  const missing = await makeKey();
  assert.deepEqual([missing.status, missing.json.code], [403, 'mfa_code_required']);
  assert.equal((await makeKey(enrolled.json.recovery_codes[0])).status, 201);
  for (const code of [enrolled.json.recovery_codes[0], 'AAAAA-AAAAA', 'text', '']) assert.equal((await makeKey(code)).status, 403);
  for (const code of ['000000', '000000']) await makeKey(code);
  const locked = await makeKey(totpNow(secret));
  assert.equal(locked.status, 429, 'five wrong codes lock the credential, even for the right code');
  assert.ok(Number(locked.headers.get('retry-after')) > 200);
  assert.equal((await api('POST', '/api/auth/mfa/disable', { code: totpNow(secret) })).status, 429, 'the lock covers disabling MFA');
  assert.equal((await makeKey(totpNow(secret), approver.key)).status, 201, 'another credential still works, for example to revoke a stolen key');

  const events = (await api('GET', '/api/audit')).json.audit_logs.map((entry) => entry.event);
  assert.ok(events.includes('mfa_recovery_code_used'));
  assert.ok(events.includes('mfa_code_rejected'));
});

test('a key for an unknown workspace is refused, not issued for the admin workspace', async (t) => {
  const { api } = await boot(t);
  const res = await api('POST', '/api/auth/api-keys', { name: 'typo', tenant_id: 'no-such-workspace' });
  assert.equal(res.status, 404);
  assert.equal((await api('GET', '/api/auth/api-keys')).json.keys.length, 0);
});

test('reports and schedules do not reveal another workspace', async (t) => {
  const { api } = await boot(t);
  const acme = await addWorkspace(api, 'acme');
  await api('POST', '/api/scope', { include: ['admin-only.example.test'], allowed_ports: [443] });
  await api('POST', '/api/assets', { asset: 'https://admin-only.example.test/' });
  assert.equal((await api('POST', '/api/schedules/run')).json.summary.success_count, 1);
  assert.equal((await api('POST', '/api/evidence/generate', {})).status, 201);

  const schedule = await api('GET', '/api/schedules', undefined, acme);
  assert.equal(schedule.status, 200);
  assert.doesNotMatch(JSON.stringify(schedule.json), /admin-only/);
  assert.match(JSON.stringify((await api('GET', '/api/schedules')).json), /admin-only/, 'the administrator still sees the results');

  const own = (await api('GET', '/api/reports/executive?format=json', undefined, acme)).json;
  const byAdmin = (await api('GET', '/api/reports/executive?format=json&tenant_id=acme')).json;
  assert.deepEqual(own.scope.include, []);
  assert.equal(own.continuous_posture.schedule_enabled, false, 'scheduled scans only cover the admin workspace');
  assert.deepEqual(byAdmin.scope, own.scope);
  assert.deepEqual(byAdmin.framework_compliance, own.framework_compliance, 'admin evidence does not count for acme');
  assert.equal((await api('GET', '/api/reports/executive?format=json&tenant_id=no-such-workspace')).status, 404);
});

test('a refused settings change leaves every setting as it was', async (t) => {
  const { api } = await boot(t);
  const before = (await api('GET', '/api/settings')).json;
  assert.equal((await api('PATCH', '/api/settings', { org_name: 'Half saved', retention_days: 90, mfa_required: true })).status, 400);
  assert.deepEqual((await api('GET', '/api/settings')).json, before);
});

test('the evidence list and drift keep working after controls are attested', async (t) => {
  const { api } = await boot(t);
  await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443] });
  await api('POST', '/api/assess', { target: 'https://app.example.test/' });
  assert.equal((await api('POST', '/api/controls/attest', {})).status, 201);
  assert.equal((await api('POST', '/api/evidence/generate', {})).status, 201);

  const evidence = await api('GET', '/api/evidence');
  assert.deepEqual([evidence.status, evidence.json.total], [200, 1]);
  assert.equal((await api('GET', '/api/drift')).status, 200);

  for (const [path, body, status] of [
    ['/api/controls/attest', { control_ids: 'not a list' }, 400],
    ['/api/controls/attest', { control_ids: ['no-such-control'] }, 400],
    ['/api/controls/attest', { compliance_pack_id: 'no-such-pack' }, 404],
    ['/api/controls/auditor/link', { valid_hours: 'eight' }, 201],
  ]) {
    assert.equal((await api('POST', path, body)).status, status, `${path} ${JSON.stringify(body)}`);
  }
  assert.doesNotMatch(JSON.stringify((await api('GET', '/api/compliance/packs')).json), new RegExp(process.cwd()), 'no server paths');
});
