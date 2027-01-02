import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { formatAuditAsCef } from '../lib/audit_chain.js';
import { boot, enrolMfa, startTarget, totpNext, totpNow } from './helpers/server.js';

async function addWorkspace(api, tenantId) {
  assert.equal((await api('POST', '/api/tenants', { tenant_id: tenantId, display_name: tenantId })).status, 201);
  const created = await api('POST', '/api/auth/api-keys', { name: `${tenantId} key`, tenant_id: tenantId, role: 'approver' });
  assert.equal(created.status, 201);
  return { key: created.json.api_key };
}

test('viewer keys cannot change anything on any route', async (t) => {
  const { api, createKey } = await boot(t);
  const { key } = await createKey('viewer');
  const sources = ['server.js', ...readdirSync('routes').map((file) => `routes/${file}`), 'ee/routes.js'];
  const writeRoutes = sources.flatMap((file) =>
    [...readFileSync(file, 'utf8').matchAll(/app\.(post|put|patch|delete)\(\s*'([^']+)'/g)]);
  assert.ok(writeRoutes.length > 40, 'the route search still matches the source');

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
    '/api/public/proofs/verify',
    '/api/reports/executive/verify',
    '/api/scope/check',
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
  const makeKey = (code, key) => api('POST', '/api/auth/api-keys', { name: 'new key', role: 'approver' }, { key, headers: code && { 'X-MFA-Code': code } });

  assert.equal((await api('POST', '/api/auth/mfa/setup', {}, { key: operator.key })).status, 403, 'nothing asks operators for a code');
  const { secret } = (await api('POST', '/api/auth/mfa/setup')).json;
  const enrolled = await api('POST', '/api/auth/mfa/enable', { code: totpNow(secret) });
  assert.equal(enrolled.status, 200);
  assert.equal((await makeKey()).status, 403, 'a workspace that enrolled is protected, also when the platform does not require MFA');
  assert.equal((await api('PATCH', '/api/settings', { org_name: 'Org', mfa_required: false })).status, 200, 'nothing is relaxed');
  assert.equal((await api('PATCH', '/api/settings', { mfa_required: true })).status, 200);

  assert.equal((await api('POST', '/api/auth/mfa/setup')).status, 409, 'a new secret needs MFA disabled first');
  assert.equal((await api('PATCH', '/api/settings', { mfa_required: false })).status, 403);
  assert.equal((await api('GET', '/api/settings')).json.mfa_required, true);

  const missing = await makeKey();
  assert.deepEqual([missing.status, missing.json.code], [403, 'mfa_code_required']);
  assert.equal((await makeKey(enrolled.json.recovery_codes[0])).status, 201);
  for (const code of [enrolled.json.recovery_codes[0], 'AAAAA-AAAAA', 'text', '']) assert.equal((await makeKey(code)).status, 403);
  for (const code of ['000000', '000000']) await makeKey(code);
  const locked = await makeKey(totpNext(secret));
  assert.equal(locked.status, 429, 'five wrong codes lock the credential, even for the right code');
  assert.ok(Number(locked.headers.get('retry-after')) > 200);
  assert.equal((await api('POST', '/api/auth/mfa/disable', { code: totpNext(secret) })).status, 429, 'the lock covers disabling MFA');

  assert.equal((await makeKey(totpNext(secret), approver.key)).json.code, 'mfa_enrollment_required', 'a key from an administrator stands for somebody else');
  const own = await enrolMfa(api, approver);
  const code = totpNext(own.secret);
  const { api_key: second } = (await makeKey(code, approver.key)).json;
  const again = await makeKey(code, approver.key);
  assert.deepEqual([again.status, again.json.code], [403, 'mfa_code_required'], 'a code that somebody saw cannot be used a second time');
  assert.match(again.json.detail, /already used/);
  for (let i = 0; i < 5; i += 1) await makeKey('000000', second);
  assert.equal((await makeKey(own.codes[0], second)).status, 429);
  assert.equal((await makeKey(own.codes[0], approver.key)).status, 201, 'the owner is not locked out and can revoke a stolen key');

  const events = (await api('GET', '/api/audit')).json.audit_logs.map((entry) => entry.event);
  assert.ok(events.includes('mfa_recovery_code_used'));
  assert.ok(events.includes('mfa_code_rejected'));
});

test('changing the scope and deciding an approval need the second factor', async (t) => {
  const { api } = await boot(t);
  const scope = { include: ['a.example.test'], expires_at: new Date(Date.now() + 86_400_000).toISOString() };
  assert.equal((await api('POST', '/api/scope', scope)).status, 200);
  const { id } = (await api('POST', '/api/approvals', { approver_email: 'ciso@bank.example' })).json;
  const { secret } = (await api('POST', '/api/auth/mfa/setup')).json;
  const { recovery_codes: codes } = (await api('POST', '/api/auth/mfa/enable', { code: totpNow(secret) })).json;
  const actions = [[`/api/approvals/${id}/decide`, { decision: 'approve' }], ['/api/scope', { ...scope, include: ['b.example.test'] }]];
  for (const [path, body] of actions) {
    const refused = await api('POST', path, body);
    assert.deepEqual([refused.status, refused.json.code], [403, 'mfa_code_required'], path);
  }
  assert.equal((await api('GET', `/api/approvals/${id}`)).json.status, 'pending');
  for (const [i, [path, body]] of actions.entries()) {
    assert.equal((await api('POST', path, body, { headers: { 'X-MFA-Code': codes[i] } })).status, 200, path);
  }
  const revoked = await api('POST', `/api/approvals/${id}/revoke`);
  assert.equal(revoked.json.status, 'revoked', 'stopping a test never waits for a code');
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
  assert.equal((await api('PATCH', '/api/settings', { org_name: 'Half saved', mfa_required: true })).status, 400);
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

test('client mistakes get a 4xx answer and raise no error alert', async (t) => {
  const { api, baseUrl } = await boot(t);
  assert.equal((await api('GET', '/api/assess/%E0%A4%A')).status, 400, 'malformed URL');
  const charset = await api('POST', '/api/scope/check', {}, { headers: { 'Content-Type': 'application/json; charset=utf-99' } });
  assert.equal(charset.status, 415);
  const broken = await fetch(`${baseUrl}/api/scope/check`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{' });
  assert.deepEqual([broken.status, await broken.json()], [400, { detail: 'Invalid JSON request body' }]);
  assert.equal((await api('GET', '/api/ops/errors')).json.total_recorded, 0);
});

test('readiness says an unreachable database is not ready, and tells strangers nothing about security settings', async (t) => {
  const { api } = await boot(t, { SQL_HOST: '127.0.0.1', SQL_PORT: '1', SQL_DB_NAME: 'x', SQL_USER: 'x', SQL_PASSWORD: 'x' });
  const { status, json } = await api('GET', '/api/ready');
  assert.deepEqual([status, json.ready, json.database], [503, false, false]);
  assert.deepEqual(Object.keys(json).filter((key) => /mfa|scope/.test(key)), []);
});

test('many people can watch a scan from one address, and starting scans stays limited', async (t) => {
  const { api } = await boot(t, { ISHASTRA_RATE_LIMIT_DISABLED: '0', ISHASTRA_BURST_LIMIT_MAX: '3' });
  const statuses = async (method, body) => { const all = []; for (let i = 0; i < 5; i += 1) all.push((await api(method, '/api/assess', body)).status); return all; };
  assert.deepEqual(await statuses('GET'), [200, 200, 200, 200, 200]);
  assert.deepEqual(await statuses('POST', {}), [400, 400, 400, 429, 429]);
});

test('health probes are never rate limited, unlike other calls', async (t) => {
  const { api } = await boot(t, { ISHASTRA_RATE_LIMIT_DISABLED: '0', ISHASTRA_RATE_LIMIT_MAX: '3' });
  const statuses = async (path) => {
    const seen = [];
    for (let i = 0; i < 5; i += 1) seen.push((await api('GET', path)).status);
    return seen;
  };
  assert.deepEqual(await statuses('/api/health'), [200, 200, 200, 200, 200]);
  assert.deepEqual(await statuses('/api/ready'), [200, 200, 200, 200, 200]);
  assert.deepEqual(await statuses('/api/settings'), [200, 200, 200, 429, 429]);
});

test('the process exits with 1 after a crash or unhandled rejection and 0 after a normal stop', async (t) => {
  for (const fault of ["throw new Error('crash on purpose')", "Promise.reject(new Error('reject on purpose'))"]) {
    const onSignal = `process.on('SIGUSR2', () => { ${fault} })`;
    const server = await boot(t, { NODE_OPTIONS: `--import data:text/javascript,${encodeURIComponent(onSignal)}` });
    assert.equal(await server.kill('SIGUSR2'), 1, fault);
    assert.match(server.getOutput(), /on purpose/);
  }
  assert.equal(await (await boot(t)).stop(), 0);
});

test('the CI gate passes only when checks really ran', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const target = await startTarget(t);
  await api('POST', '/api/scope', { include: ['127.0.0.1', 'unreachable.example.test'], allowed_ports: [443, target.port] });
  const gate = (body) => api('POST', '/api/ci/gate', body);

  const unreachable = await gate({ target: 'https://unreachable.example.test/', fail_on: 'high' });
  assert.deepEqual([unreachable.status, unreachable.json.passed, unreachable.json.exit_code], [422, false, 2]);
  assert.match(unreachable.json.reason, /inconclusive/i);
  assert.equal((await api('GET', `/api/assess/${unreachable.json.job_id}/ci-summary`)).json.ci_gate, 'inconclusive');

  const reached = await gate({ target: target.url, fail_on: 'critical' });
  assert.deepEqual([reached.status, reached.json.passed, reached.json.exit_code], [200, true, 0]);
  assert.equal((await gate({ target: target.url, fail_on: 'hihg' })).status, 400, 'a misspelled threshold must not disable the gate');
});

test('a scope whose ports are all invalid is refused, not opened to every port', async (t) => {
  const { api } = await boot(t);
  assert.equal((await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: ['https', 99999] })).status, 400);
  assert.equal((await api('GET', '/api/scope')).json.configured, false);
});

test('a finished assessment cannot be cancelled', async (t) => {
  const { api } = await boot(t);
  await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443] });
  const job = (await api('POST', '/api/assess', { target: 'https://app.example.test/' })).json;
  assert.equal((await api('POST', `/api/assess/${job.id}/cancel`)).status, 409);
  const { state, verdict } = (await api('GET', `/api/assess/${job.id}`)).json;
  assert.deepEqual([state, verdict], [job.state, job.verdict]);
});

test('no permit verifies after a workspace reset, revoked or not', async (t) => {
  const { api } = await boot(t);
  await api('POST', '/api/scope', { include: ['app.example.test'] });
  const issue = async () => (await api('POST', '/api/permits', { tester_name: 'Tess', hosts: ['app.example.test'], emergency_contact: 'soc@example.test' })).json;
  const [revoked, live] = [await issue(), await issue()];
  await api('POST', `/api/permits/${revoked.id}/revoke`);
  const verifies = async ({ token }) => (await api('POST', '/api/permits/verify', { token })).json.valid;
  assert.deepEqual([await verifies(revoked), await verifies(live)], [false, true]);
  assert.equal((await api('POST', '/api/workspace/reset')).status, 200);
  assert.deepEqual([await verifies(revoked), await verifies(live)], [false, false], 'a wiped permit can no longer be revoked by hand');
});

test('the schedule is off until someone saves it, and a run is recorded when it starts', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  assert.equal((await api('GET', '/api/schedules')).json.enabled, false, 'nothing would run, so it must not say enabled');

  let answer;
  const requested = new Promise((resolve) => { answer = resolve; });
  const target = await startTarget(t, (_req, res) => { answer(); setTimeout(() => res.end('slow'), 100); });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  await api('POST', '/api/assets', { asset: target.url });
  const run = api('POST', '/api/schedules/run');
  await requested;
  assert.ok((await api('GET', '/api/schedules')).json.last_run_at, 'a run longer than the timer interval must not start twice');
  assert.equal((await run).status, 200);
});

test('a scheduled scan that finds something records an alert for the ops webhook', async (t) => {
  const { api } = await boot(t, {
    ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1',
    ISHASTRA_ERROR_WEBHOOK_URL: 'https://hooks.example.test/scan',
    ISHASTRA_WEBHOOK_ALLOWLIST: 'hooks.example.test',
  });
  const target = await startTarget(t, (_req, res) => res.end('<html>hello</html>'));
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  await api('POST', '/api/assets', { asset: target.url });
  const { summary } = (await api('POST', '/api/schedules/run')).json;
  assert.ok(summary.alert, 'a scan that finds something records an alert');
  assert.ok(summary.alert.total > 0, 'the alert counts the findings it saw');
  // The made-up webhook host does not resolve, so delivery fails — but the attempt proves the scan tried to tell someone.
  assert.equal(summary.alert.delivered, false);
  assert.match(summary.alert.reason, /DNS|lookup|resolve|Blocked/i, 'it tried to reach the configured webhook');
});

test('a run by hand can answer as soon as its scans are started', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  const answered = Promise.withResolvers();
  const target = await startTarget(t, async (_req, res) => { await answered.promise; res.end('slow'); });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  await api('POST', '/api/assets', { asset: target.url });
  const { summary } = (await api('POST', '/api/schedules/run', { async: true })).json;
  answered.resolve();
  assert.deepEqual([summary.success_count, summary.results[0].status], [1, 'queued']);
  assert.equal((await api('GET', `/api/assess/${summary.results[0].job_id}`)).json.trigger, 'scheduled');
});

test('what a request asks for is applied or refused, never dropped silently', async (t) => {
  const { api } = await boot(t);
  const policy = (await api('POST', '/api/policies', { name: 'P', include: ['app.example.test'] })).json;
  const config = { exclude: ['admin.example.test'] };
  for (const [method, path] of [['POST', '/api/policies'], ['PATCH', `/api/policies/${policy.policy_id}`]]) {
    const { status, json } = await api(method, path, { name: 'P', config });
    assert.equal(status, 400, method);
    assert.match(json.detail, /include, exclude and allowed_ports/);
  }
  assert.equal((await api('POST', '/api/tenants', { tenant_id: 'acme', tier: 'gold' })).status, 400);

  await api('POST', '/api/imports/findings', { format: 'nuclei', content: JSON.stringify({ 'template-id': 't', info: { name: 'n', severity: 'low' }, host: 'https://app.example.test', 'matched-at': 'https://app.example.test/' }) });
  const [finding] = (await api('GET', '/api/findings')).json.items;
  const change = (body) => api('PATCH', `/api/findings/${finding.fingerprint}`, body);
  assert.equal((await change({ status: 'gone' })).status, 400);
  assert.equal((await change({ due_at: 1900000000, owner: 'Asha' })).json.due_at, 1900000000);
});

test('an external scanner does not get the secrets of the server', async (t) => {
  const bin = mkdtempSync(path.join(os.tmpdir(), 'ishastra-scanner-'));
  t.after(() => rmSync(bin, { recursive: true }));
  const seen = path.join(bin, 'environment.txt');
  writeFileSync(path.join(bin, 'nmap'), `#!/bin/sh\nenv > '${seen}'\ncat > /dev/null # nuclei also waits for the end of its input\necho '<port portid="80"><state state="closed"/></port>'\n`, { mode: 0o755 });
  const site = await startTarget(t, (_req, res) => res.end('ok'));
  const { api } = await boot(t, {
    PATH: `${bin}:${process.env.PATH}`, ISHASTRA_EXTERNAL_SCANNERS: '1', ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', SQL_ADMIN_PASSWORD: 'database-secret',
  });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [site.port] });
  const { json } = await api('POST', '/api/assess', { target: site.url, profile: 'ports' });
  assert.equal(json.coverage.adapters.find((run) => run.adapter === 'nmap').state, 'ok');
  const environment = readFileSync(seen, 'utf8');
  assert.match(environment, /^PATH=/m);
  assert.doesNotMatch(environment, /^(?:ISHASTRA|SQL)_/m);
});

test('an administrator who switches off their own second factor does not end the requirement of the platform', async (t) => {
  const { api } = await boot(t);
  const { codes } = await enrolMfa(api);
  assert.equal((await api('PATCH', '/api/settings', { mfa_required: true })).status, 200);
  assert.equal((await api('POST', '/api/auth/mfa/disable', { code: codes[0] })).status, 200);
  assert.equal((await api('GET', '/api/settings')).json.mfa_required, true);
  assert.equal((await api('PATCH', '/api/settings', { mfa_required: false })).json.code, 'mfa_enrollment_required');
});

test('one workspace cannot start scans or store data without limit', async (t) => {
  const waiting = [];
  let released = false;
  const site = await startTarget(t, (_req, res) => (released ? res.end('ok') : waiting.push(res)));
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [site.port] });
  const start = () => api('POST', '/api/assess', { target: site.url, async: true });
  const started = await Promise.all(Array.from({ length: 104 }, start));
  assert.ok(started.every(({ status }) => status === 202));
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.equal(waiting.length, 4, 'the others wait for their turn');
  assert.equal((await start()).status, 429);
  const cancelled = started.slice(8).map(({ json }) => api('POST', `/api/assess/${json.id}/cancel`));
  assert.ok((await Promise.all(cancelled)).every(({ status }) => status === 200));
  released = true;
  waiting.forEach((res) => res.end('ok'));
  let states;
  for (let i = 0; i < 40; i += 1) {
    states = (await Promise.all(started.slice(0, 8).map(({ json }) => api('GET', `/api/assess/${json.id}`)))).map(({ json }) => json.state);
    if (states.every((state) => state === 'completed')) break;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  assert.deepEqual(new Set(states), new Set(['completed']), 'each one gets its turn');

  assert.equal((await api('POST', '/api/incidents', { title: 'x', evidence: ['x'.repeat(150_000)] })).status, 413);
  assert.doesNotMatch(formatAuditAsCef([{ event: 'x', target: 'a\rCEF:0|forged' }], '1'), /\r/);
});
