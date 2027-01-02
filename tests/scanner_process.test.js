import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { boot, startScanner, startTarget } from './helpers/server.js';

const LOOPBACK = { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1', ISHASTRA_TEST_SCANNER: '0' };

async function setUp(t, env, port) {
  const { api } = await boot(t, { ...LOOPBACK, ...env });
  await api('POST', '/api/scope', { include: ['127.0.0.1', 'localhost'], allowed_ports: [port] });
  return api;
}

async function separate(t) {
  const scanner = await startScanner();
  t.after(() => scanner.stop());
  return { scanner, env: { ISHASTRA_SCANNER_SOCKET: scanner.socket } };
}

async function finished(api, id) {
  for (;;) {
    const { json: job } = await api('GET', `/api/assess/${id}`);
    if (!['queued', 'running'].includes(job.state)) return job;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

test('a scan in the scanner process gives the same result as one inside the server', async (t) => {
  const site = await startTarget(t, (req, res) => {
    const body = { '/': '<p>welcome</p>', '/.git/HEAD': 'ref: refs/heads/main' }[req.url];
    if (req.headers.cookie !== 'sid=abc') return res.writeHead(302, { location: '/login' }).end();
    return res.writeHead(body ? 200 : 404, { 'content-type': req.url === '/' ? 'text/html' : 'text/plain' }).end(body);
  });
  const { env } = await separate(t);
  const results = [];
  for (const mode of [{}, env]) {
    const api = await setUp(t, mode, site.port);
    const { json: job } = await api('POST', '/api/assess', { target: site.url, auth_headers: { Cookie: 'sid=abc' } });
    results.push({
      state: job.state,
      verdict: job.verdict,
      authenticated: job.authenticated,
      probe: { ...job.http_probe, checked_at: 0, elapsed_ms: 0 },
      runs: job.coverage.adapters.map((run) => ({ ...run, elapsed_ms: 0 })),
      findings: job.findings.map(({ title, check, severity, category, cwe, confidence, verification, evidence, remediation }) => ({ title, check, severity, category, cwe, confidence, verification, evidence, remediation })),
    });
  }
  assert.ok(results[0].findings.some((f) => f.title.includes('/.git/HEAD')));
  assert.deepEqual(results[1], results[0]);
});

test('a restart of the scanner loses no scan, and a scanner that keeps dying ends only its assessment', async (t) => {
  let onRequest;
  let answer;
  const site = await startTarget(t, (_req, res) => { onRequest(); answer(res); });
  const nextRequest = () => new Promise((resolve) => { onRequest = resolve; });
  const { scanner, env } = await separate(t);
  const api = await setUp(t, env, site.port);
  const start = async () => {
    answer = () => {};
    const requested = nextRequest();
    const { json } = await api('POST', '/api/assess', { target: site.url, async: true });
    await requested;
    await scanner.kill();
    return json.id;
  };

  const lost = await start();
  answer = (res) => res.end('ok');
  await scanner.start();
  assert.equal((await finished(api, lost)).state, 'completed', 'the server waits for the scanner and sends the scan again');

  const broken = await start();
  const requestedAgain = nextRequest();
  await scanner.start();
  await requestedAgain;
  await scanner.kill();
  const job = await finished(api, broken);
  assert.deepEqual([job.state, /scanner stopped twice/.test(job.verdict)], ['failed', true], job.verdict);
  await scanner.start();
});

test('the server uses only answers of the scanner that have the expected form', async (t) => {
  let answer;
  const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-scanner-'));
  const socket = path.join(dir, 'scanner.sock');
  const fake = net.createServer((connection) => connection.on('error', () => {}).once('data', () => connection.end(answer))).listen(socket);
  t.after(() => { fake.close(); rmSync(dir, { recursive: true }); });
  const site = await startTarget(t);
  const api = await setUp(t, { ISHASTRA_SCANNER_SOCKET: socket }, site.port);
  const scan = async (result) => {
    answer = typeof result === 'string' ? result : JSON.stringify(result);
    const { json } = await api('POST', '/api/assess', { target: site.url, async: true });
    return finished(api, json.id);
  };
  const probe = { mode: 'live_checked', target: site.url, status_code: 200, headers: {}, headers_score: 0 };
  const finding = { check: 'ishastra-git-exposure', title: 'A', severity: 'high', category: 'exposure', verification: 'live_scanner', evidence: 'e', remediation: 'r' };
  const result = { httpProbe: probe, signInSent: false, runs: { 'ishastra-git-exposure': { state: 'ok' } }, findings: [finding], blocked: [] };

  const unusable = [
    'text', 'null', '[]', '{}', ' '.repeat(9 * 1024 * 1024),
    { httpProbe: { ...probe, target: 'javascript:alert(1)' } }, { httpProbe: { ...probe, target: 5 } }, { httpProbe: { ...probe, headers: { referrer_policy_value: {} } } },
    { runs: { 'ishastra-git-exposure': { state: {} } } }, ...[5, [null], [{ title: {} }]].map((undecided) => ({ runs: { 'ishastra-git-exposure': { state: 'ok', undecided } } })), { blocked: [null] }, { blocked: [{ reason: {} }] },
    ...[null, { ...finding, title: {} }, { ...finding, title: '' }, { ...finding, severity: 'none' }, { ...finding, check: 'nmap' }, { ...finding, verification: 'human_verified' }].map((bad) => ({ findings: [finding, bad] })),
    { findings: Array(2001).fill(finding) },
  ];
  for (const part of unusable) {
    const job = await scan(typeof part === 'string' ? part : { ...result, ...part });
    assert.deepEqual([job.state, /cannot be used/.test(job.verdict)], ['failed', true], `${JSON.stringify(part).slice(0, 200)}: ${job.verdict}`);
  }
  assert.equal((await api('GET', '/api/findings')).json.items.length, 0);

  const more = { status: 'resolved', owner: 'x', tenant_id: 'other', fingerprint: 'x', retest_history: [1] };
  const job = await scan({ ...result, runs: { ...result.runs, nmap: { state: 'ok' } }, findings: [{ ...finding, ...more }] });
  assert.ok(!job.coverage.adapters.some((run) => run.adapter === 'nmap'), 'only checks that were asked for count');
  const { json: { items } } = await api('GET', '/api/findings');
  const stored = items.find((f) => f.check === finding.check);
  assert.deepEqual([stored.status, stored.owner, stored.tenant_id, stored.fingerprint === 'x', stored.retest_history], ['open', 'unassigned', 'admin', false, []]);
});

test('the certificate authority that the server trusts also counts in the scanner', async (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'ishastra-ca-'));
  const [key, cert] = ['key.pem', 'cert.pem'].map((name) => path.join(dir, name));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const site = https.createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (_req, res) => res.end('ok'));
  await new Promise((resolve) => site.listen(0, '127.0.0.1', resolve));
  t.after(() => { site.close(); site.closeAllConnections(); rmSync(dir, { recursive: true }); });
  const { port } = site.address();
  const { env } = await separate(t);
  const isRefused = async (extra) => {
    const api = await setUp(t, { ...env, ...extra }, port);
    const { json: job } = await api('POST', '/api/assess', { target: `https://localhost:${port}/` });
    return job.findings.some((f) => f.title === 'Untrusted TLS Certificate');
  };
  assert.equal(await isRefused({ NODE_EXTRA_CA_CERTS: cert }), false);
  assert.equal(await isRefused({ NODE_EXTRA_CA_CERTS: '' }), true, 'it counts only for the server that trusts it');
});
