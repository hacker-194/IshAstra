import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { canonicalJson } from '../lib/audit_chain.js';
import { boot, startTarget } from './helpers/server.js';

async function setUp(t) {
  const site = { exposed: true, status: 200, protected: false };
  const target = await startTarget(t, (req, res) => {
    if (site.protected && req.url !== '/') {
      res.writeHead(403, { 'x-vercel-mitigated': 'challenge' });
      return res.end('Vercel Security Checkpoint');
    }
    const leak = site.exposed && req.url === '/.git/HEAD';
    res.writeHead(leak || req.url === '/' ? site.status : 404, { 'content-type': 'text/plain' });
    return res.end(leak ? 'ref: refs/heads/main\n' : 'hello');
  });
  const server = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await server.api('POST', '/api/scope', { program: 'Contract 12', include: ['127.0.0.1'], allowed_ports: [target.port] });
  const scan = async (options) => (await server.api('POST', '/api/assess', { target: target.url, ...options })).json;
  const leakOf = (job) => job.findings.find((f) => f.title.includes('/.git/HEAD'));
  return { ...server, site, target, scan, leakOf };
}

test('a finding is verified as fixed only by a check that ran again and did not find it', async (t) => {
  const { api, site, scan, leakOf } = await setUp(t);
  const { fingerprint, check } = leakOf(await scan());
  assert.equal(check, 'ishastra-git-exposure');
  const url = `/api/findings/${fingerprint}`;
  const stored = async () => (await api('GET', url)).json;
  const retest = async () => {
    const started = await api('POST', `${url}/retest`);
    assert.equal(started.status, 202);
    for (;;) {
      const { json: job } = await api('GET', `/api/assess/${started.json.id}`);
      if (!['queued', 'running'].includes(job.state)) return job;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  };

  const typed = await api('POST', `${url}/retest`, { outcome: 'verified_fixed' });
  assert.equal(typed.status, 400, 'nobody can type that a fix was verified');
  assert.equal((await api('GET', `${url}/proof`)).status, 409);

  assert.match((await retest()).verdict, /^Still there/);
  assert.equal((await stored()).status, 'open');

  site.exposed = false;
  for (site.status of [403, 503]) assert.match((await retest()).verdict, /^Not decided/);
  assert.equal((await stored()).status, 'open');

  site.status = 200;
  const job = await retest();
  assert.match(job.verdict, /^Fixed/);
  const fixed = await stored();
  assert.deepEqual([fixed.status, fixed.verification, fixed.fix.job_id, fixed.fix.check], ['resolved', 'retest_verified_fixed', job.id, check]);
  assert.match(fixed.fix.audit_hash, /^[0-9a-f]{64}$/);
  assert.equal(fixed.retest_history.at(-1).outcome, 'verified_fixed');

  assert.match((await retest()).verdict, /^Fixed/);
  await api('PATCH', url, { status: 'risk_accepted' });
  assert.match((await retest()).verdict, /^Fixed/);
  assert.equal((await stored()).status, 'resolved');

  site.exposed = true;
  const again = leakOf(await scan());
  assert.deepEqual([again.fingerprint, again.status, again.fix], [fingerprint, 'open', null]);
});

test('an ordinary assessment also confirms fixes, but leaves the decisions of people alone', async (t) => {
  const { api, site, scan, leakOf } = await setUp(t);
  const first = await scan();
  const leak = leakOf(first);
  const accepted = first.findings.find((f) => f.title.includes('Referrer-Policy'));
  await api('PATCH', `/api/findings/${leak.fingerprint}`, { status: 'risk_accepted' });
  site.exposed = false;
  await scan();
  assert.equal((await api('GET', `/api/findings/${leak.fingerprint}`)).json.status, 'risk_accepted');
  await api('PATCH', `/api/findings/${leak.fingerprint}`, { status: 'in_progress' });
  const job = await scan();
  assert.deepEqual(job.fixed, [{ fingerprint: leak.fingerprint, title: leak.title }]);
  assert.match(job.verdict, /1 earlier finding\(s\) fixed/);
  assert.equal((await api('GET', `/api/findings/${accepted.fingerprint}`)).json.status, 'open', 'what is still reported stays open');
});

test('a fix is not checked with a policy that was deleted, and the answer says what helps', async (t) => {
  const { api, site, target, scan, leakOf } = await setUp(t);
  const { policy_id: id } = (await api('POST', '/api/policies', { name: 'P', include: ['127.0.0.1'], allowed_ports: [target.port] })).json;
  const { fingerprint } = leakOf(await scan({ policy_id: id }));
  await api('DELETE', `/api/policies/${id}`);
  site.exposed = false;
  const check = await api('POST', `/api/findings/${fingerprint}/retest`);
  assert.deepEqual([check.status, check.json.detail], [409, 'The policy of the assessment that found this was deleted. Start a new assessment of the target.']);
  await scan();
  assert.equal((await api('GET', `/api/findings/${fingerprint}`)).json.status, 'resolved', 'the advice helps');
});

test('an imported finding can be reported as fixed, which is no verification', async (t) => {
  const { api } = await boot(t);
  const content = { 'template-id': 'panel', info: { name: 'Exposed panel', severity: 'high' }, 'matched-at': 'https://p.example.test/' };
  const [{ fingerprint }] = (await api('POST', '/api/imports/findings', { format: 'nuclei', content })).json.items;
  const check = await api('POST', `/api/findings/${fingerprint}/retest`);
  assert.equal(check.status, 409);
  assert.match(check.json.detail, /import/);
  const { finding } = (await api('POST', `/api/findings/${fingerprint}/retest`, { outcome: 'reported_fixed', note: 'vendor mail' })).json;
  assert.deepEqual([finding.status, finding.verification], ['resolved', 'reported_fixed']);
  assert.equal((await api('GET', `/api/findings/${fingerprint}/proof`)).status, 409);
});

test('anybody can check a proof of fix with the public key, and a changed or forged one is refused', async (t) => {
  const { api, baseUrl, site, scan, leakOf, target } = await setUp(t);
  const { fingerprint } = leakOf(await scan());
  site.exposed = false;
  await scan();
  const review = (await api('POST', '/api/ptaas/reviews', { finding_fingerprint: fingerprint, reviewer: 'A. Auditor' })).json;
  await api('PATCH', `/api/ptaas/reviews/${review.id}`, { status: 'verified', exploitability_notes: 'Fix confirmed' });
  const { status, json: proof } = await api('GET', `/api/findings/${fingerprint}/proof`);
  assert.equal(status, 200, 'a review of the fix does not take the proof away');
  assert.equal(proof.target, target.url);
  assert.equal(proof.scope.program, 'Contract 12');
  assert.equal(proof.accepted_by.reviewer, 'A. Auditor');
  assert.ok(proof.first_seen <= proof.fix.verified_at);

  const open = async (route, body) => (await fetch(baseUrl + route, body && { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json();
  assert.match(await (await fetch(`${baseUrl}/verify`)).text(), /Check a proof or report/);
  const { public_key: publicKey } = await open('/api/public/signing-key');
  const verify = (value) => open('/api/public/proofs/verify', { proof: value });
  assert.deepEqual(await verify(proof).then(({ valid, still_fixed }) => ({ valid, still_fixed })), { valid: true, still_fixed: true });

  const forger = crypto.generateKeyPairSync('ed25519');
  const { signature: _signature, ...content } = { ...proof, public_key: forger.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
  const forged = { ...content, signature: crypto.sign(null, Buffer.from(canonicalJson(content)), forger.privateKey).toString('base64') };
  const wrong = [forged, { ...proof, title: 'Something else' }, { ...proof, signature: 'x' }, { ...proof, note: 'added' }, {}, null, 'text', [proof]];
  for (const value of wrong) assert.equal((await verify(value)).valid, false, JSON.stringify(value)?.slice(0, 80));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ishastra-proof-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const offline = (value, ...args) => {
    fs.writeFileSync(path.join(dir, 'proof.json'), JSON.stringify(value));
    const { status: code, stdout, stderr } = spawnSync(process.execPath, [path.resolve('bin/ishastra.mjs'), 'verify-bundle', 'proof.json', ...args], {
      cwd: dir, encoding: 'utf8', env: { ...process.env, ISHASTRA_BUNDLE_SECRET: '' },
    });
    return `${code} ${stdout}${stderr}`;
  };
  assert.match(offline(proof, `--public-key=${publicKey}`), /^0 .*proof of fix: VALID/s);
  assert.match(offline(forged, `--public-key=${publicKey}`), /^1 .*INVALID/s);
  assert.match(offline(proof, '--public-key=nonsense'), /^2 .*not a public key/s, 'a wrong key says nothing about the proof');
  assert.match(offline(proof), /^1 .*--public-key/s);

  site.exposed = true;
  await scan();
  const later = await verify(proof);
  assert.deepEqual([later.valid, later.still_fixed], [true, false], 'the holder of an old proof learns that the problem is back');
});

test('a robot check that starts during the scan is no answer of the site, and proves no fix', async (t) => {
  const { api, site, scan, leakOf } = await setUp(t);
  const { fingerprint } = leakOf(await scan());
  site.protected = true;
  const job = await scan();
  assert.equal(job.state, 'partial');
  const { state, detail } = job.coverage.adapters.find((run) => run.adapter === 'ishastra-git-exposure');
  assert.equal(state, 'unreachable');
  assert.match(detail, /Vercel anti-bot challenge/);
  const { json: finding } = await api('GET', `/api/findings/${fingerprint}`);
  assert.equal(finding.status, 'open');
  assert.equal(finding.fix, null);
});

test('a site that refuses or hides everything has not fixed anything', async (t) => {
  let answer;
  const secrets = (req) => (req.url === '/aws/credentials' ? [200, 'aws_access_key_id = x'] : [req.url === '/' ? 200 : 404, 'hello']);
  const target = await startTarget(t, (req, res) => {
    const [status, body] = answer(req);
    res.writeHead(status, { 'content-type': 'text/plain' }).end(body);
  });
  const { api } = await boot(t, { ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE: '1' });
  await api('POST', '/api/scope', { include: ['127.0.0.1'], allowed_ports: [target.port] });
  const scan = async () => (await api('POST', '/api/assess', { target: target.url, profile: 'cloud-config' })).json;

  answer = secrets;
  const { fingerprint } = (await scan()).findings.find((f) => f.title.includes('AWS'));
  const isFixed = (job) => job.fixed.some((f) => f.fingerprint === fingerprint);
  answer = () => [403, 'Forbidden'];
  assert.equal(isFixed(await scan()), false, 'a firewall');
  answer = () => [200, 'Under maintenance'];
  assert.equal(isFixed(await scan()), false, 'a maintenance page');
  assert.equal((await api('GET', `/api/findings/${fingerprint}/proof`)).status, 409);
  answer = (req) => (req.url === '/aws/credentials' ? [404, ''] : secrets(req));
  assert.equal(isFixed(await scan()), true);
  assert.equal((await api('GET', `/api/findings/${fingerprint}/proof`)).status, 200);

  await api('PATCH', `/api/findings/${fingerprint}`, { status: 'open' });
  await api('POST', '/api/findings/bulk', { fingerprints: [fingerprint], status: 'resolved' });
  assert.equal((await api('GET', `/api/findings/${fingerprint}/proof`)).status, 409, 'typing "resolved" is no proof');
  const [entry] = (await api('GET', '/api/audit?event=findings_bulk_updated')).json.audit_logs;
  assert.deepEqual(entry.fingerprints, [fingerprint]);
});
