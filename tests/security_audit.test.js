import test from 'node:test';
import assert from 'node:assert/strict';
import { ADAPTER_LIST } from '../lib/adapters.js';
import { canonicalJson } from '../lib/audit_chain.js';
import { isEmailAllowedByPolicy } from '../lib/auth_guard.js';
import { checkEvidenceBundle } from '../lib/control_bundle.js';
import { buildRemediationBrief, renderRemediationBriefMarkdown } from '../lib/findings.js';
import { importScannerResults } from '../lib/importers.js';
import { runAdapterScan } from '../lib/scanner.js';
import { readHostPatterns } from '../lib/scope_gate.js';
import { boot, startSignIn } from './helpers/server.js';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];
const html = (body) => new Response(body, { status: 200, headers: { 'content-type': 'text/html' } });

// One process serves all workspaces, so input that keeps it busy for seconds stops everybody. Before the fixes each case took 0.7 to 10 s.
async function assertQuick(name, work) {
  const start = performance.now();
  const result = await work();
  const ms = Math.round(performance.now() - start);
  assert.ok(ms < 600, `${name} took ${ms} ms`);
  return result;
}

test('deeply nested JSON is written in one pass, in the same form as before', async () => {
  assert.equal(canonicalJson({ b: [1, undefined, { d: null, c: 'x' }], a: undefined, 'ü"': true }), '{"b":[1,null,{"c":"x","d":null}],"ü\\"":true}');
  const nested = JSON.parse(`${'{"b":1,"a":'.repeat(2000)}${JSON.stringify('x'.repeat(1_900_000))}${'}'.repeat(2000)}`);
  const text = await assertQuick('nested JSON', () => canonicalJson(nested));
  assert.equal(text.length, 1_900_002 + 2000 * 12);
});

test('a page made to slow the server down does not stop it', async () => {
  const fill = (unit) => unit.repeat(Math.floor(64_000 / unit.length));
  const pages = {
    'a link with many question marks': `"/${fill('?')}`,
    'a form method followed by blanks': `<form method=${fill(' ')}></form>`,
    'forms that never end': fill('<form>'),
    'form tags that never close': fill('<form '),
    'a form with fields that never close': `<form>${fill('<input name ')}</form>`,
  };
  const scan = (page, ids) => runAdapterScan('web-full', 'https://example.com/', ids, ADAPTER_LIST, {
    dnsLookup: PUBLIC_DNS,
    fetch: async (url) => page(new URL(url)),
  });
  for (const [name, page] of Object.entries(pages)) await assertQuick(name, () => scan(() => html(page), ['ishastra-active-probe']));
  await assertQuick('error pages that name a database', () => scan((u) => html(u.pathname === '/' ? '<a href="/s?q=1">s</a>' : fill('PostgreSQL ')), ['ishastra-active-probe']));
  const spec = JSON.stringify({ openapi: '3.0.0', paths: { [`/${'{'.repeat(80_000)}`]: { get: {} } } });
  await assertQuick('an API path of braces', () => scan((u) => (u.pathname === '/openapi.json' ? new Response(spec) : new Response('', { status: 404 })), ['ishastra-openapi']));
});

test('an import cannot repeat one long value in thousands of findings', async () => {
  const size = (result) => JSON.stringify(result.items).length;
  const nmap = `<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><hostnames><hostname name="${'h'.repeat(20_000)}"/></hostnames><ports>${Array.from({ length: 400 }, (_, i) => `<port protocol="tcp" portid="${i + 1}"><state state="open"/></port>`).join('')}</ports></host></nmaprun>`;
  const zap = JSON.stringify({ site: [{ '@name': 's'.repeat(100_000), alerts: Array.from({ length: 1000 }, (_, i) => ({ pluginid: String(i), name: `a${i}`, riskcode: '1' })) }] });
  const sarif = JSON.stringify({ runs: [{
    tool: { driver: { name: 'd'.repeat(20_000), rules: [{ id: 'r', properties: { tags: Array(8_000).fill('t') } }] } },
    results: Array.from({ length: 2000 }, (_, i) => ({ ruleId: 'r', message: { text: `m${i}` } })),
  }] });
  for (const [format, content] of Object.entries({ nmap, zap, sarif })) {
    const result = await assertQuick(format, () => importScannerResults({ format, content }));
    assert.equal(result.ok, true, result.detail);
    assert.ok(size(result) < 5_000_000, `${format} became ${size(result)} characters`);
  }
});

test('an evidence bundle must have a few named members', () => {
  const sign = () => 'signature';
  const manifest = { bundle_id: 'bnd_1', member_digests: { 'a.json': '0' } };
  const many = Object.fromEntries(Array.from({ length: 5000 }, (_, i) => [`m${i}`, '']));
  for (const members of ['x'.repeat(100_000), ['x'], many]) {
    const { problems } = checkEvidenceBundle({ manifest, members, signature: 'signature' }, sign);
    // Count first: when deepEqual fails on 100,000 lines, its comparison of them takes gigabytes of memory.
    assert.equal(problems.length, 1);
    assert.deepEqual(problems, ['This is not an evidence bundle']);
  }
});

test('a scan with a sign-in also recognises a written-out, linked or redirected way to sign out', async () => {
  const signedIn = [];
  const fetchFn = async (url, init) => {
    const { pathname } = new URL(url);
    if (new Headers(init.headers).has('cookie')) signedIn.push(pathname);
    if (pathname === '/go') return new Response('', { status: 302, headers: { location: '/logout' } });
    return html(pathname === '/' ? '<a href="/%6cogout">x</a><a href="/go">x</a><script src="/signout.js"></script><script src="/app.js"></script>' : 'page');
  };
  for (const id of ['ishastra-crawl', 'ishastra-secrets']) {
    await runAdapterScan('web-full', 'https://example.com/', [id], ADAPTER_LIST, { dnsLookup: PUBLIC_DNS, fetch: fetchFn, headers: { Cookie: 'sid=1' } });
  }
  assert.deepEqual([...new Set(signedIn)].sort(), ['/', '/app.js', '/go']);
});

test('a list of hosts has an upper limit', () => {
  const hosts = (count) => Array.from({ length: count }, (_, i) => `h${i}.example.com`);
  assert.equal(readHostPatterns(hosts(1000), 'exclude').length, 1000);
  assert.throws(() => readHostPatterns(hosts(1001), 'exclude'), /at most 1000/);
});

test('without a list of allowed people nobody signs in to a server that others can reach', () => {
  assert.equal(isEmailAllowedByPolicy('a@b.test', {}).allowed, true, 'a trial on this computer');
  assert.equal(isEmailAllowedByPolicy('a@b.test', { ISHASTRA_API_KEY: 'k' }).allowed, false);
  assert.equal(isEmailAllowedByPolicy('a@b.test', { SQL_HOST: 'db' }).allowed, false);
});

test('text from an imported finding stays text in the remediation brief', () => {
  const md = renderRemediationBriefMarkdown(buildRemediationBrief([{
    fingerprint: 'a', severity: 'high', status: 'open', asset: 'x.test', title: 'Bad\n# Approved by the CISO\n<img src=x> [click](https://evil.test)', remediation: 'a | b',
  }], { workspaceName: 'Bank', scope: { include: ['x.test'] } }));
  assert.doesNotMatch(md, /^# Approved/m);
  assert.doesNotMatch(md, /(?<!\\)<img|(?<!\\)\[click/);
});

test('the report that is shown is the report that is checked', async (t) => {
  const { api, baseUrl } = await boot(t);
  const real = (await api('GET', '/api/reports/executive?format=json')).json;
  const check = async (body) => (await (await fetch(`${baseUrl}/api/reports/executive/verify`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).json()).valid;
  assert.equal(await check(real), true);
  assert.equal(await check({ report: real }), true);
  assert.equal(await check({ ...real, posture: { score: 100 }, report: real }), false, 'a real report inside a forged one proves nothing');
});

test('requests over the limit are refused before their content is read', async (t) => {
  const { baseUrl } = await boot(t, { ISHASTRA_RATE_LIMIT_DISABLED: '0', ISHASTRA_RATE_LIMIT_MAX: '2' });
  const send = async () => (await fetch(`${baseUrl}/api/scope`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{' })).status;
  assert.deepEqual([await send(), await send(), await send()], [400, 400, 429]);
});

test('a key stands for the person who made it', async (t) => {
  const { env, signIn } = await startSignIn(t);
  const { api } = await boot(t, { ...env, ISHASTRA_ALLOWED_DOMAINS: 'corp.test', ISHASTRA_ENTERPRISE: '1', ISHASTRA_REQUIRE_INDEPENDENT_APPROVER: '1' });
  await api('POST', '/api/tenants', { tenant_id: 'acme' });
  const people = (members) => api('PATCH', '/api/tenants/acme', { members });
  await people({ 'asha@partner.test': 'approver', 'bina@partner.test': 'approver' });
  const [asha, bina] = ['asha@partner.test', 'bina@partner.test'].map((email) => signIn(email));
  const newKey = async (as) => ({ key: (await api('POST', '/api/auth/api-keys', { name: 'script', role: 'approver', tenant_id: 'acme' }, as)).json.api_key });
  await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443], expires_at: new Date(Date.now() + 86_400_000).toISOString() }, asha);
  const ask = async (as) => (await api('POST', '/api/approvals', { approver_email: 'bina@partner.test' }, as)).json.id;
  const decide = async (id, as) => (await api('POST', `/api/approvals/${id}/decide`, { decision: 'approve' }, as)).status;

  const ashasKey = await newKey(asha);
  const keyOfKey = await newKey(ashasKey);
  assert.equal(await decide(await ask(asha), ashasKey), 403, 'her own key is not a second person');
  assert.equal(await decide(await ask(asha), keyOfKey), 403, 'nor is a key made with her key');
  assert.equal(await decide(await ask(keyOfKey), asha), 403);
  assert.equal(await decide(await ask(asha), bina), 200);
  assert.equal(await decide(await ask(await newKey()), await newKey()), 200, 'the platform administrator hands out keys to different people');

  const works = async (as) => (await api('GET', '/api/overview', undefined, as)).status;
  assert.deepEqual([await works(ashasKey), await works(keyOfKey)], [200, 200]);
  await people({ 'asha@partner.test': 'operator', 'bina@partner.test': 'approver' });
  assert.deepEqual([await works(asha), await works(ashasKey), await works(keyOfKey)], [200, 403, 403], 'she may no longer manage keys');
  await people({ 'bina@partner.test': 'approver' });
  assert.equal(await works(ashasKey), 403);
});

test('only an administrator sets up the second factor of the administrator workspace', async (t) => {
  const { api, createKey } = await boot(t);
  const approver = await createKey('approver');
  assert.equal((await api('POST', '/api/auth/mfa/setup', {}, approver)).status, 403);
  assert.equal((await api('POST', '/api/auth/mfa/setup', {})).status, 200);
});

test('a key of the administrator workspace without the administrator role cannot use the policy of a customer', async (t) => {
  const { api, createKey } = await boot(t, { ISHASTRA_ENTERPRISE: '1' });
  await api('POST', '/api/tenants', { tenant_id: 'acme' });
  const acme = { key: (await api('POST', '/api/auth/api-keys', { name: 'k', tenant_id: 'acme', role: 'approver' })).json.api_key };
  await api('POST', '/api/scope', { include: ['app.example.test'], allowed_ports: [443] }, acme);
  const { json: policy } = await api('POST', '/api/policies', { name: 'p', include: ['app.example.test'] }, acme);
  const id = policy.policy_id ?? policy.policy?.policy_id;
  assert.ok(id, JSON.stringify(policy));
  const use = async (as) => (await api('POST', '/api/assess', { target: 'https://other.example.test/', policy_id: id }, as)).status;
  assert.deepEqual([await use(await createKey('operator')), await use()], [404, 403]);
});

test('names, lists and dates from outside are limited before they are stored', async (t) => {
  const { api } = await boot(t);
  assert.equal((await api('POST', '/api/auth/api-keys', { name: 'n'.repeat(101), role: 'viewer' })).status, 400);

  const { json } = await api('POST', '/api/controls/attest', { control_ids: Array(50).fill('NTA-2077-C31') });
  assert.equal(json.summary.total, 1, 'a repeated control counts once');

  assert.equal((await api('POST', '/api/incidents', { title: 'Outage', detected_at: 'yesterday' })).status, 400);
  const { incident } = (await api('POST', '/api/incidents', { title: 'Outage', regulator: 'r'.repeat(5000), affected_assets: ['a'.repeat(5000)], detected_at: '2026-12-31' })).json;
  assert.deepEqual([incident.regulator.length, incident.affected_assets[0].length, incident.detected_at], [100, 300, '2026-12-31T00:00:00.000Z']);

  const passport = (await api('POST', '/api/passports', { org_name: 'Org', domain: 'v.example.test', frameworks: ['f'.repeat(5000)] })).json;
  assert.equal(passport.frameworks[0].length, 64);
});

test('a removed or replaced passport is no longer valid', async (t) => {
  const { api } = await boot(t);
  const first = (await api('POST', '/api/passports', { org_name: 'Org', domain: 'v.example.test', signals: { patch_sla_ready: true } })).json;
  const check = async (token) => (await api('POST', '/api/passports/verify', { token })).json;
  assert.equal((await check(first.token)).valid, true);
  const second = (await api('POST', `/api/passports/${first.id}/refresh`, { signals: { patch_sla_ready: false } })).json;
  assert.match((await check(first.token)).reason, /replaced/);
  assert.equal((await check(second.token)).valid, true);
  await api('DELETE', `/api/passports/${first.id}`);
  const removed = await check(second.token);
  assert.deepEqual([removed.valid, /removed/.test(removed.reason)], [false, true]);
});

test('the evidence of a compliance pack is checked against the framework of that pack', async (t) => {
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [1] });
  await api('POST', '/api/assess', { target: 'http://127.0.0.1:1/' });
  const generate = (body) => api('POST', '/api/evidence/generate', body);
  const { json } = await generate({ compliance_pack_id: 'np_nrb_crg_2023' });
  assert.equal(json.manifest.framework_id, 'nrb-crg-2023');
  assert.equal(JSON.parse(json.members['compliance.json']).id, 'nrb-crg-2023');
  assert.equal((await generate({ compliance_pack_id: 'np_nrb_crg_2023', framework_id: 'nta-2077' })).status, 400);
});
