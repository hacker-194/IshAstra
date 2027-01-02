import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { boot, bootServer, startTarget } from './helpers/server.js';

const LOOPBACK = { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' };
const SCAN_PLACES = { 'the server': {}, 'the scanner process': { ISHASTRA_TEST_SCANNER: '1' } };
const inAnHour = () => new Date(Date.now() + 3600_000).toISOString();

function temporaryDirectory() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-authorization-'));
  process.once('exit', () => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function setScope(api, scope) {
  assert.equal((await api('POST', '/api/scope', scope)).status, 200);
}

async function approve(api, approval) {
  const { status, json } = await api('POST', '/api/approvals', { approver_email: 'ciso@customer.test', expires_at: inAnHour(), ...approval });
  assert.equal(status, 201);
  assert.equal((await api('POST', `/api/approvals/${json.id}/decide`, { decision: 'approve' })).status, 200);
  return json.id;
}

test('a redirect cannot lead a scan beyond what the customer approved', async (t) => {
  const { api } = await boot(t, { ...LOOPBACK, ISHASTRA_REQUIRE_APPROVAL: '1' });
  const reached = new Set();
  const target = await startTarget(t, (req, res) => {
    const host = req.headers.host.split(':')[0];
    reached.add(host);
    if (host === '127.0.0.1') res.writeHead(302, { Location: `http://localhost:${target.port}/` });
    res.end('ok');
  });
  await setScope(api, { include: ['127.0.0.1', 'localhost'], allowed_ports: [target.port] });
  await approve(api, { targets: ['127.0.0.1'], exclude: ['localhost'], allowed_ports: [target.port] });

  assert.equal((await api('POST', '/api/assess', { target: target.url })).status, 201);
  assert.deepEqual([...reached], ['127.0.0.1']);
});

test('external scanners need an approval that covers POST requests', async (t) => {
  const { api } = await boot(t, { ...LOOPBACK, ISHASTRA_REQUIRE_APPROVAL: '1', ISHASTRA_EXTERNAL_SCANNERS: '' });
  const target = await startTarget(t);
  const limits = { targets: ['127.0.0.1'], allowed_ports: [target.port] };
  await setScope(api, { include: ['127.0.0.1'], allowed_ports: [target.port] });
  const nuclei = async () => {
    const { json: job } = await api('POST', '/api/assess', { target: target.url, profile: 'web-deep' });
    return job.coverage.adapters.find((run) => run.adapter === 'nuclei');
  };
  const readOnly = await approve(api, limits);
  assert.match((await nuclei()).detail, /approval covers only GET, HEAD/);
  await api('POST', `/api/approvals/${readOnly}/revoke`);
  await approve(api, { ...limits, methods: ['GET', 'POST'] });
  assert.equal((await nuclei()).state, 'unavailable', 'only the missing program stops it now');
});

for (const [place, env] of Object.entries(SCAN_PLACES)) test(`withdrawing any part of the authorization stops the running scan (scan in ${place})`, async (t) => {
  const { api } = await boot(t, { ...LOOPBACK, ...env, ISHASTRA_REQUIRE_APPROVAL: '1' });
  let requests = 0;
  let onRequest;
  const target = await startTarget(t, (_req, res) => {
    requests += 1;
    onRequest();
    setTimeout(() => res.end('ok'), 200);
  });
  const limits = { include: ['127.0.0.1'], allowed_ports: [target.port] };
  const withdrawals = {
    'approval revoked': ({ approval }) => api('POST', `/api/approvals/${approval}/revoke`),
    'scope narrowed': () => api('POST', '/api/scope', { ...limits, exclude: ['127.0.0.1'] }),
    'policy revoked': ({ policy }) => api('POST', `/api/policies/${policy}/revoke`),
  };
  for (const [name, withdraw] of Object.entries(withdrawals)) {
    await setScope(api, limits);
    const approval = await approve(api, { targets: ['127.0.0.1'], allowed_ports: [target.port] });
    const policy = (await api('POST', '/api/policies', { name: 'P', ...limits })).json.policy_id;
    const firstRequest = new Promise((resolve) => { onRequest = resolve; });
    const { json: job } = await api('POST', '/api/assess', { target: target.url, policy_id: policy, async: true });
    await firstRequest;

    const answer = await withdraw({ policy, approval });
    assert.equal(answer.status, 200);
    if (name === 'policy revoked') assert.equal(answer.json.cancelled_jobs, 1);
    await sleep(50);
    const sentBefore = requests;
    const stopped = (await api('GET', `/api/assess/${job.id}`)).json;
    assert.equal(stopped.state, 'cancelled', name);
    assert.match(stopped.verdict, /excluded|revoked|approval/i, 'the verdict gives the reason');
    await sleep(500);
    assert.equal(requests, sentBefore, `${name}: no request after the withdrawal`);

    const [newest] = (await api('GET', '/api/audit?event=scope_gate_denied')).json.audit_logs
      .concat((await api('GET', '/api/audit?event=approval_required_denied')).json.audit_logs)
      .filter((entry) => entry.job === job.id);
    assert.ok(newest?.reason, `${name}: the audit log says why the scan stopped`);
  }
});

for (const [place, env] of Object.entries(SCAN_PLACES)) test(`a scan that may continue follows a narrowed scope (scan in ${place})`, async (t) => {
  const { api } = await boot(t, { ...LOOPBACK, ...env });
  const reached = new Set();
  let firstRequest;
  const started = new Promise((resolve) => { firstRequest = resolve; });
  let answer;
  const answered = new Promise((resolve) => { answer = resolve; });
  const target = await startTarget(t, async (req, res) => {
    const host = req.headers.host.split(':')[0];
    reached.add(host);
    firstRequest();
    await answered;
    if (host === '127.0.0.1') res.writeHead(302, { Location: `http://localhost:${target.port}/` });
    res.end('ok');
  });
  const limits = { include: ['127.0.0.1', 'localhost'], allowed_ports: [target.port] };
  await setScope(api, limits);
  const scan = api('POST', '/api/assess', { target: target.url });
  await started;
  await setScope(api, { ...limits, exclude: ['localhost'] });
  answer();
  const { json: job } = await scan;
  assert.notEqual(job.state, 'cancelled');
  assert.deepEqual([...reached], ['127.0.0.1']);
  assert.equal(job.scope_snapshot.exclude.length, 0, 'the record keeps the scope the scan started with');
});

test('a restart does not resume a scan whose approval was revoked', async (t) => {
  const env = {
    ...LOOPBACK,
    ISHASTRA_REQUIRE_APPROVAL: '1',
    ISHASTRA_JOB_QUEUE_FILE: path.join(temporaryDirectory(), 'queue.json'),
  };
  let requests = 0;
  const target = await startTarget(t, () => { requests += 1; });
  const first = await boot(t, env);
  await setScope(first.api, { include: ['127.0.0.1'], allowed_ports: [target.port] });
  await approve(first.api, { targets: ['127.0.0.1'], allowed_ports: [target.port] });
  const { json: job } = await first.api('POST', '/api/assess', { target: target.url, async: true });
  while (requests === 0) await sleep(20);
  await first.stop();

  const second = await boot(t, env);
  requests = 0;
  let state;
  for (let i = 0; i < 40 && !['cancelled', 'completed', 'partial'].includes(state); i += 1) {
    await sleep(50);
    ({ state } = (await second.api('GET', `/api/assess/${job.id}`)).json);
  }
  assert.equal(state, 'cancelled');
  assert.equal(requests, 0);
});

test('a restart applies an edited scope file and otherwise keeps the scope saved in the dashboard', async () => {
  const dir = temporaryDirectory();
  const file = path.join(dir, 'scope.json');
  const env = { ISHASTRA_SCOPE_FILE: file, ISHASTRA_JOB_QUEUE_FILE: path.join(dir, 'queue.json') };
  const writeFile = (host) => writeFileSync(file, JSON.stringify({ program: 'Pilot', include: [host] }));
  const scopeAfterStart = async (thenDo) => {
    const server = await bootServer(env);
    try {
      const scope = (await server.api('GET', '/api/scope')).json;
      await thenDo?.(server.api);
      return scope.include?.[0] ?? null;
    } finally {
      await server.stop();
    }
  };

  writeFile('v1.example.test');
  const saveInDashboard = (api) => setScope(api, { include: ['dashboard.example.test'] });
  assert.equal(await scopeAfterStart(saveInDashboard), 'v1.example.test');
  assert.equal(await scopeAfterStart(), 'dashboard.example.test', 'the file did not change');
  writeFile('v2.example.test');
  assert.equal(await scopeAfterStart(), 'v2.example.test', 'the file was edited');
  rmSync(file);
  assert.equal(await scopeAfterStart(), null, 'the only authorization on record is gone');
});

test('host patterns that can never match are refused when they are saved', async (t) => {
  const { api } = await boot(t);
  const { policy_id: id } = (await api('POST', '/api/policies', { name: 'Before', include: ['a.example.test'] })).json;
  const requests = [
    ['POST', '/api/scope', { include: ['a.example.test'], exclude: ['https://b.example.test/'] }],
    ['POST', '/api/policies', { name: 'New', exclude: ['b.example.test:8443'] }],
    ['PATCH', `/api/policies/${id}`, { name: 'After', exclude: 'b.example.test, c.example.test' }],
    ['PATCH', `/api/policies/${id}`, { name: 'After', expires_at: 'tomorrow' }],
    ['POST', '/api/approvals', { targets: ['http://a.example.test/'], approver_email: 'ciso@customer.test', expires_at: inAnHour() }],
  ];
  for (const [method, route, body] of requests) {
    const { status, json } = await api(method, route, body);
    assert.equal(status, 400, `${method} ${route} ${JSON.stringify(body)}`);
    assert.match(json.detail, /host name, \*\.domain|expires_at/);
  }
  assert.equal((await api('GET', '/api/scope')).json.configured, false);
  assert.equal((await api('GET', `/api/policies/${id}`)).json.name, 'Before', 'a refused change alters nothing');
  assert.equal((await api('GET', '/api/policies')).json.items.length, 1);
});

test('a password in a target address is refused and stored nowhere', async (t) => {
  const { api, getOutput } = await boot(t);
  await setScope(api, { include: ['app.example.test'] });
  const { id } = (await api('POST', '/api/passports', { org_name: 'Vendor', domain: 'app.example.test' })).json;
  const target = 'https://tess:hunter2@app.example.test/';
  const requests = [
    ['/api/assess', { target }],
    ['/api/ci/gate', { target }],
    ['/api/scope/check', { target }],
    ['/api/assets', { asset: target }],
    ['/api/assets', { asset: 'tess:hunter2@app.example.test' }],
    [`/api/passports/${id}/probe`, { target }],
  ];
  for (const [route, body] of requests) {
    const { status, json } = await api('POST', route, body);
    assert.equal(status, 400, route);
    assert.match(json.detail, /user name and password/);
  }
  assert.doesNotMatch(JSON.stringify((await api('GET', '/api/audit')).json) + getOutput(), /hunter2/);
});

test('a testing permit covers only authorized hosts and ends with the scope', async (t) => {
  const { api } = await boot(t);
  const issue = (...hosts) => api('POST', '/api/permits', { tester_name: 'Tess', hosts, emergency_contact: 'soc@example.test' });
  assert.equal((await issue('app.example.test')).status, 403, 'there is no scope yet');

  const scopeEnds = Date.now() + 1800_000;
  await setScope(api, { include: ['*.example.test'], exclude: ['pay.example.test'], expires_at: new Date(scopeEnds).toISOString() });
  for (const hosts of [['pay.example.test'], ['app.example.test', 'app.other.test'], ['*.example.test']]) {
    assert.equal((await issue(...hosts)).status, 403, hosts.join());
  }
  const { status, json } = await issue('app.example.test');
  assert.equal(status, 201);
  assert.ok(json.valid_until <= scopeEnds / 1000);
});

test('a passport probe needs authorization, the vendor\'s own host and an answer', async (t) => {
  const { api } = await boot(t, { ...LOOPBACK, ISHASTRA_REQUIRE_APPROVAL: '1' });
  let requests = 0;
  const target = await startTarget(t, (_req, res) => { requests += 1; res.end('ok'); });
  const closedPort = target.port === 1 ? 2 : 1;
  await setScope(api, { include: ['127.0.0.1', 'localhost'], allowed_ports: [target.port, closedPort] });
  const passport = (await api('POST', '/api/passports', { org_name: 'Vendor', domain: '127.0.0.1', valid_days: 7 })).json;
  const probe = (url) => api('POST', `/api/passports/${passport.id}/probe`, { target: url });

  assert.equal((await probe(target.url)).status, 403, 'the customer has not approved it');
  await approve(api, { targets: ['127.0.0.1', 'localhost'], allowed_ports: [target.port, closedPort] });
  assert.equal((await probe(`http://localhost:${target.port}/`)).status, 400, 'another host says nothing about this vendor');
  assert.equal(requests, 0);

  assert.equal((await probe(`http://127.0.0.1:${closedPort}/`)).status, 200);
  const read = async () => (await api('GET', `/api/passports/${passport.id}`)).json;
  assert.deepEqual(await read(), passport, 'no answer, no change');

  assert.equal((await probe(target.url)).status, 200);
  const probed = await read();
  assert.equal(probed.signals.recent_assessment, true);
  assert.equal(probed.expires_at, passport.expires_at, 'a probe does not extend the validity');

  await api('POST', '/api/assess', { target: target.url });
  const second = (await api('POST', '/api/passports', { org_name: 'Vendor', domain: '127.0.0.1' })).json;
  assert.equal(second.signals.recent_assessment, true, 'an assessment of the domain counts too');
  assert.equal((await api('POST', '/api/passports', { org_name: 'Other', domain: 'localhost' })).json.signals.recent_assessment, false);
});

test('scheduled runs scan what the scope names, on the ports it allows', async (t) => {
  const { api } = await boot(t, LOOPBACK);
  const target = await startTarget(t);
  await setScope(api, { include: ['*.corp.example.test', '127.0.0.1'], allowed_ports: [target.port] });
  const { summary } = (await api('POST', '/api/schedules/run')).json;
  assert.deepEqual(summary.results.map((r) => [r.target, r.error]), [[`http://127.0.0.1:${target.port}/`, undefined]]);
  const denied = await api('GET', '/api/audit?event=scope_gate_denied');
  assert.deepEqual(denied.json.audit_logs, [], 'the scheduler does not try targets it may not scan');
});

test('every route needs a key, and a read-only key changes nothing', async (t) => {
  const forEverybody = ['/api/health', '/api/ready', '/api/auth/client-config', '/api/public/signing-key', '/api/public/proofs/verify',
    '/api/public/passport/:id', '/api/controls/auditor/:token', '/api/controls/auditor/verify', '/api/reports/executive/verify'];
  const onlyReads = ['/api/scope/check', '/api/compliance/packs/load', '/api/evidence/verify', '/api/passports/verify', '/api/permits/verify'];
  const source = ['server.js', ...readdirSync('routes').map((file) => `routes/${file}`), 'ee/routes.js'].map((file) => readFileSync(file, 'utf8')).join('\n');
  const routes = [...source.matchAll(/app\.(get|post|put|patch|delete)\('(\/api\/[^']+)'/g)].map((m) => [m[1].toUpperCase(), m[2]]);
  assert.ok(routes.length > 90, 'the routes are read from the source, so that a new one is checked too');

  const { api } = await boot(t);
  const { json: { api_key: viewer } } = await api('POST', '/api/auth/api-keys', { name: 'reader', role: 'viewer' });
  for (const [method, route] of routes.filter(([, path]) => !forEverybody.includes(path))) {
    const call = (key) => api(method, route.replace(/:\w+/g, 'x'), method === 'GET' ? undefined : {}, { key });
    assert.equal((await call('')).status, 401, `${method} ${route} without a key`);
    if (method !== 'GET' && !onlyReads.includes(route)) assert.equal((await call(viewer)).status, 403, `${method} ${route} with a read-only key`);
  }
});

test('a private address cannot be saved in a scope that will never let it be scanned', async (t) => {
  const { api } = await boot(t);
  for (const host of ['10.0.0.5', '192.168.1.1', 'localhost', '*.corp.internal', '[::1]', '10.1', '0177.0.0.1', '0x7f.1', '169.254.43518']) {
    const { status, json } = await api('POST', '/api/scope', { include: ['app.example.com', host] });
    assert.deepEqual([status, /private address/.test(json.detail)], [400, true], host);
  }
  assert.equal((await api('POST', '/api/scope', { include: ['*.example.com', '192.0.2.10'], exclude: ['10.0.0.5'] })).status, 200);
});

test('a public CIDR scope is accepted; a private or over-broad CIDR is refused', async (t) => {
  const { api } = await boot(t);
  assert.equal((await api('POST', '/api/scope', { include: ['203.0.113.0/24'] })).status, 200);
  const priv = await api('POST', '/api/scope', { include: ['10.0.0.0/24'] });
  assert.equal(priv.status, 400);
  assert.match(priv.json.detail, /private/i);
  const broad = await api('POST', '/api/scope', { include: ['8.0.0.0/8'] });
  assert.equal(broad.status, 400);
  assert.match(broad.json.detail, /broad/i);
});

test('a policy can only be created for a workspace that exists', async (t) => {
  const { api } = await boot(t);
  const create = (tenant) => api('POST', '/api/policies', { name: 'P', include: ['app.example.test'], tenant });
  assert.equal((await create('no-such-workspace')).status, 404);
  assert.equal((await create('admin')).status, 201);
});
