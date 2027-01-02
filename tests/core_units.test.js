import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { json } from 'node:stream/consumers';
import test from 'node:test';
import tls from 'node:tls';

import { buildScanAlert, createErrorMonitor } from '../lib/error_monitor.js';
import { checkFirebaseDomainConfig, isEmailAllowedByPolicy, parseCsvList } from '../lib/auth_guard.js';
import {
  APPROVAL_STATUSES,
  computeScopeApprovalHash,
  createApprovalRequest,
  decideApprovalRequest,
  findMatchingApproval,
  revokeApprovalRequest,
} from '../lib/approvals.js';
import { createDomainChallenge, verifyDomainOwnership } from '../lib/domain_verify.js';
import { importScannerResults } from '../lib/importers.js';
import { createCertificate, startTarget } from './helpers/server.js';

test('error_monitor redacts secrets, keeps bounded buffer, and blocks SSRF webhook URLs', async () => {
  const monitor = createErrorMonitor({ maxEvents: 3, webhookUrl: 'http://169.254.169.254/latest/meta-data/' });

  const e1 = monitor.record(new Error('Failed with Bearer super-secret-token and ishastra_0123456789abcdef0123456789'), {
    log: false,
    source: 'http',
    route: '/api/test',
    meta: { password: 'pw', api_key: 'k', safe: 'ok' },
  });
  assert.ok(!e1.message.includes('super-secret-token'));
  assert.ok(e1.message.includes('Bearer [REDACTED]'));
  assert.ok(e1.message.includes('ishastra_[REDACTED]'));
  assert.equal(e1.meta.password, '[REDACTED]');
  assert.equal(e1.meta.api_key, '[REDACTED]');
  assert.equal(e1.meta.safe, 'ok');

  monitor.record(new Error('err2'), { log: false });
  monitor.record(new Error('err3'), { log: false });
  monitor.record(new Error('err4'), { log: false });

  const listed = monitor.list({ limit: 10 });
  assert.equal(listed.buffered, 3);
  assert.equal(listed.total_recorded, 4);

  const wh = await monitor.notifyWebhook(e1);
  assert.equal(wh.sent, false);
  assert.match(wh.reason, /^Blocked/);

  const cleared = monitor.clear();
  assert.equal(cleared.cleared, 3);
  assert.equal(monitor.list().buffered, 0);
});

test('the log line about a lost alert stays one line, whatever the other side answers', async (t) => {
  const { promise: line, resolve } = Promise.withResolvers();
  t.mock.method(console, 'warn', resolve);
  const dnsLookup = async () => { throw Object.assign(new Error('not found'), { code: 'X\n[IshAstra] forged' }); };
  createErrorMonitor({ webhookUrl: 'https://hooks.example.test/', destinationOptions: { dnsLookup } }).record(new Error('Disk is full'), { log: false });
  assert.match(await line, /not delivered.*X\\n\[IshAstra\] forged/);
});

test('an error alert goes to the address that was checked, and to no other', async (t) => {
  const received = [];
  const answer = async (req, res) => {
    received.push([req.method, req.headers.host, await json(req)]);
    res.writeHead(req.url === '/alerts' ? 200 : 302, { location: '/alerts' }).end();
  };
  const { port } = await startTarget(t, answer);
  const certificate = createCertificate(t, 'hooks.example.test');
  const secure = https.createServer(certificate, answer);
  await new Promise((resolve) => secure.listen(0, '127.0.0.1', resolve));
  t.after(() => { secure.close(); secure.closeAllConnections(); });

  // Nobody knows this name, so an alert arrives only when it goes to the address of the first lookup.
  const send = (webhookUrl, answers = ['127.0.0.1', '169.254.169.254']) => {
    const dnsLookup = async () => {
      if (!answers.length) throw Object.assign(new Error('not found'), { code: 'ENOTFOUND' });
      return [{ address: answers.shift(), family: 4 }];
    };
    const monitor = createErrorMonitor({ webhookUrl, destinationOptions: { allowLoopback: true, dnsLookup } });
    return monitor.notifyWebhook(monitor.record(new Error('Disk is full'), { log: false, level: 'warning' }));
  };
  const host = `hooks.example.test:${port}`;
  const secureUrl = `https://hooks.example.test:${secure.address().port}/alerts`;
  assert.deepEqual(await send(`http://${host}/alerts`), { sent: true });
  const [[method, name, body]] = received;
  assert.deepEqual([method, name, body.event.message], ['POST', host, 'Disk is full']);
  assert.match(body.text, /Disk is full/, 'chat webhooks show this field');

  assert.deepEqual(await send(`http://${host}/moved`), { sent: false, reason: 'HTTP 302' });
  assert.deepEqual(await send(`http://${host}/alerts`, []), { sent: false, reason: 'DNS lookup failed (ENOTFOUND)' });
  assert.match((await send(secureUrl)).reason, /certificate/);
  assert.equal(received.length, 2, 'nothing else was sent');

  const trusted = tls.getCACertificates();
  t.after(() => tls.setDefaultCACertificates(trusted));
  tls.setDefaultCACertificates([certificate.cert]);
  assert.deepEqual(await send(secureUrl), { sent: true }, 'the certificate is checked for the name, not for the address');
});

test('buildScanAlert warns only when a scheduled scan finds something, and not the same thing twice', () => {
  const summary = { results: [
    { target: 'https://shop.example.test/', findings: 2 },
    { target: 'https://api.example.test/', findings: 1 },
    { target: 'https://clean.example.test/', findings: 0 },
  ] };
  const first = buildScanAlert(summary, undefined);
  assert.equal(first.total, 3, 'it sums the findings across targets');
  assert.ok(first.event, 'the first run that finds something alerts');
  assert.equal(first.event.kind, 'scheduled_scan');
  assert.match(first.event.text, /scheduled scan/i);
  assert.match(first.event.text, /3 problem/);
  assert.match(first.event.text, /2 target/, 'it counts only the targets that had findings');

  assert.equal(buildScanAlert(summary, 3).event, null, 'the same count as last time does not alert again');
  assert.equal(buildScanAlert({ results: [{ target: 'x', findings: 0 }] }, 3).event, null, 'no findings, no alert');
  assert.ok(buildScanAlert({ results: [{ target: 'x', findings: 5 }] }, 3).event, 'a changed count alerts');
});

test('a scheduled-scan alert carries its own wording to the webhook, not the error wording', async (t) => {
  const received = [];
  const { port } = await startTarget(t, async (req, res) => { received.push(await json(req)); res.writeHead(200).end(); });
  const dnsLookup = async () => [{ address: '127.0.0.1', family: 4 }];
  const monitor = createErrorMonitor({ webhookUrl: `http://hooks.example.test:${port}/scan`, destinationOptions: { allowLoopback: true, dnsLookup } });
  const { event } = buildScanAlert({ results: [{ target: 'https://shop.example.test/', findings: 2 }] }, undefined);
  assert.deepEqual(await monitor.notifyWebhook(event), { sent: true });
  assert.match(received[0].text, /scheduled scan/i, 'the webhook shows the scan wording');
  assert.equal(received[0].event.kind, 'scheduled_scan');
});

test('auth_guard enforces production allowlists and checks Firebase domain configuration', () => {
  assert.deepEqual(parseCsvList('Example.Test, user@foo.test '), ['example.test', 'user@foo.test']);
  assert.equal(isEmailAllowedByPolicy('a@b.test', { NODE_ENV: 'production' }).allowed, false);
  assert.equal(isEmailAllowedByPolicy('lead@org.test', { NODE_ENV: 'production', ISHASTRA_ALLOWED_DOMAINS: 'org.test' }).allowed, true);
  assert.equal(isEmailAllowedByPolicy('other@evil.test', { NODE_ENV: 'production', ISHASTRA_ALLOWED_EMAILS: 'lead@org.test' }).allowed, false);

  const badProd = checkFirebaseDomainConfig({ projectId: 'p', authDomain: 'p.firebaseapp.com' }, { NODE_ENV: 'production' });
  assert.equal(badProd.ok, false);
  assert.ok(badProd.warnings.some((w) => w.includes('Authorized Domains')));

  const goodProd = checkFirebaseDomainConfig(
    { projectId: 'p', authDomain: 'auth.example.test' },
    { NODE_ENV: 'production', ISHASTRA_ALLOWED_DOMAINS: 'example.test' },
  );
  assert.equal(goodProd.ok, true);
});

test('approvals enforce validation, independent approvers, revocation, and scope-hash invalidation', () => {
  const future = new Date(Date.now() + 86400_000).toISOString();
  const scopeDoc = {
    include: ['app.example.test'],
    exclude: ['admin.example.test'],
    allowed_ports: [443],
    expires_at: future,
  };

  const created = createApprovalRequest({
    tenantId: 't1',
    requesterId: 'tester-1',
    approverEmail: 'ciso@customer.test',
    targets: scopeDoc.include,
    exclude: scopeDoc.exclude,
    allowedPorts: scopeDoc.allowed_ports,
    methods: ['GET', 'HEAD'],
    expiresAt: future,
    scopeDoc,
  });
  assert.equal(created.ok, true);
  assert.equal(created.approval.status, APPROVAL_STATUSES.PENDING);

  const selfApprove = decideApprovalRequest(created.approval, {
    decision: 'approve',
    actorId: 'tester-1',
    actorEmail: 'tester@firm.test',
    requireIndependentApprover: true,
  });
  assert.equal(selfApprove.ok, false);
  assert.equal(selfApprove.status, 403);

  const approved = decideApprovalRequest(created.approval, {
    decision: 'approve',
    actorId: 'cust-1',
    actorEmail: 'ciso@customer.test',
    requireIndependentApprover: true,
  });
  assert.equal(approved.ok, true);

  assert.equal(findMatchingApproval([approved.approval], { target: 'https://app.example.test/', scopeDoc, method: 'GET' }).approved, true);
  assert.equal(findMatchingApproval([approved.approval], { target: 'https://app.example.test/', scopeDoc, method: 'DELETE' }).approved, false);

  const changedScope = { ...scopeDoc, include: ['app.example.test', 'api.example.test'] };
  assert.notEqual(computeScopeApprovalHash(scopeDoc), computeScopeApprovalHash(changedScope));
  assert.equal(findMatchingApproval([approved.approval], { target: 'https://app.example.test/', scopeDoc: changedScope }).approved, false);

  revokeApprovalRequest(approved.approval, { actorId: 'cust-1', reason: 'Window closed' });
  assert.equal(approved.approval.status, APPROVAL_STATUSES.REVOKED);
  assert.equal(findMatchingApproval([approved.approval], { target: 'https://app.example.test/', scopeDoc }).approved, false);
});

test('domain_verify generates TXT challenges and verifies with pluggable resolver', async () => {
  const ch = createDomainChallenge({ domain: 'app.example.test', tenantId: 't1' });
  assert.equal(ch.ok, true);
  assert.equal(ch.record.txt_host, '_ishastra.app.example.test');
  assert.ok(ch.record.note.includes('does not replace'));

  const okRes = await verifyDomainOwnership(ch.record, {
    resolveTxt: async (host) => (host === '_ishastra.app.example.test' ? [[ch.record.txt_value]] : []),
  });
  assert.equal(okRes.verified, true);

  const missRes = await verifyDomainOwnership(ch.record, {
    resolveTxt: async () => {
      const e = new Error('not found');
      e.code = 'ENODATA';
      throw e;
    },
  });
  assert.equal(missRes.verified, false);

  const late = await verifyDomainOwnership({ ...ch.record, expires_at: 1 }, { resolveTxt: async () => [[ch.record.txt_value]] });
  assert.equal(late.verified, false, 'an expired record proves nothing about today');
  assert.match(late.reason, /expired/);
});

test('importers parse Nuclei, Nmap XML, ZAP JSON, and SARIF 2.1.0 with SHA-256 hashes and reject XXE', () => {
  const nuclei = importScannerResults({
    format: 'nuclei',
    tenantId: 't1',
    content: JSON.stringify({
      'template-id': 'missing-hsts',
      'matched-at': 'https://app.example.test/',
      info: { name: 'Missing HSTS', severity: 'medium', description: 'Header absent', classification: { 'cwe-id': ['CWE-319'] } },
    }),
  });
  assert.equal(nuclei.ok, true);
  assert.equal(nuclei.count, 1);
  assert.match(nuclei.items[0].evidence_hash, /^[a-f0-9]{64}$/);
  assert.match(nuclei.source_file_sha256, /^[a-f0-9]{64}$/);

  const xxe = importScannerResults({
    format: 'nmap',
    tenantId: 't1',
    content: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>',
  });
  assert.equal(xxe.ok, false);
  assert.equal(xxe.status, 400);

  const nmap = importScannerResults({
    format: 'nmap',
    tenantId: 't1',
    content: `<nmaprun><host><address addr="127.0.0.1"/><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="fixture" version="1.0"/></port></ports></host></nmaprun>`,
  });
  assert.equal(nmap.ok, true);
  assert.equal(nmap.count, 1);

  const zap = importScannerResults({
    format: 'zap',
    tenantId: 't1',
    content: JSON.stringify({
      site: [{ '@name': 'https://app.example.test', alerts: [{ pluginid: '10021', name: 'X-Content-Type-Options Missing', riskcode: '1', desc: 'Missing nosniff', solution: 'Add header', cweid: '693' }] }],
    }),
  });
  assert.equal(zap.ok, true);
  assert.equal(zap.count, 1);

  const sarif = importScannerResults({
    format: 'sarif',
    tenantId: 't1',
    content: JSON.stringify({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'local-check' } }, results: [{ ruleId: 'R1', level: 'error', message: { text: 'SQL injection risk' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'https://app.example.test/api' } } }] }] }],
    }),
  });
  assert.equal(sarif.ok, true);
  assert.equal(sarif.count, 1);
  assert.equal(sarif.items[0].severity, 'high');
});

test('repository files: optimized favicon, npm ci + routes in Dockerfile, Postgres compose, idempotent migration, consolidated CI', () => {
  const icoSize = fs.statSync(path.resolve('public/favicon.ico')).size;
  assert.ok(icoSize < 10_000, `favicon.ico should be <10KB (got ${icoSize})`);

  const dockerfile = fs.readFileSync(path.resolve('Dockerfile'), 'utf8');
  assert.ok(dockerfile.includes('npm ci --omit=dev'), 'Dockerfile must use npm ci');
  assert.ok(dockerfile.includes('routes ./routes'), 'Dockerfile must copy routes/');
  assert.ok(dockerfile.includes('e[e] ./ee'), 'Dockerfile must copy ee/, and must build without it');
  assert.ok(dockerfile.includes('drizzle ./drizzle'), 'Dockerfile must copy drizzle/');
  assert.ok(dockerfile.includes('compliance_packs ./compliance_packs'), 'Dockerfile must copy compliance_packs/');

  const compose = fs.readFileSync(path.resolve('docker-compose.yml'), 'utf8');
  assert.ok(compose.includes('postgres:16-alpine'), 'docker-compose.yml must include PostgreSQL service');
  assert.ok(compose.includes('condition: service_healthy'), 'app must wait for healthy postgres');

  const migration = fs.readFileSync(path.resolve('drizzle/0000_initial.sql'), 'utf8');
  for (const tbl of ['users', 'workspace_state', 'workspace_records', 'audit_entries', 'revoked_permit_ids']) {
    assert.ok(migration.includes(`CREATE TABLE IF NOT EXISTS "${tbl}"`), `migration missing ${tbl}`);
  }

  const workflows = fs.readdirSync(path.resolve('.github/workflows')).filter((f) => f.endsWith('.yml'));
  assert.ok(workflows.length <= 5, `expected <=5 consolidated workflows, got ${workflows.length}: ${workflows.join(', ')}`);
  assert.ok(workflows.includes('security-gate.yml'));
});
