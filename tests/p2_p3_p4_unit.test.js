import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import { createErrorMonitor } from '../lib/error_monitor.js';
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

test('error_monitor redacts secrets, keeps bounded buffer, and blocks SSRF webhook URLs', async () => {
  let called = 0;
  const monitor = createErrorMonitor({
    maxEvents: 3,
    webhookUrl: 'http://169.254.169.254/latest/meta-data/',
    fetchImpl: async () => {
      called += 1;
      return { ok: true };
    },
  });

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
  assert.equal(called, 0);

  const cleared = monitor.clear();
  assert.equal(cleared.cleared, 3);
  assert.equal(monitor.list().buffered, 0);
});

test('an error alert is really sent to the configured webhook', async () => {
  const sent = [];
  const monitor = createErrorMonitor({
    webhookUrl: 'https://203.0.113.10/alerts',
    fetchImpl: async (url, { body }) => { sent.push([url, JSON.parse(body)]); return { ok: true, status: 200 }; },
  });
  const event = monitor.record(new Error('Disk is full'), { log: false, level: 'warning' });
  assert.deepEqual(await monitor.notifyWebhook(event), { sent: true });
  const [[url, body]] = sent;
  assert.equal(url, 'https://203.0.113.10/alerts');
  assert.equal(body.event.id, event.id);
  assert.match(body.text, /Disk is full/, 'chat webhooks show this field');

  const refusing = createErrorMonitor({ webhookUrl: 'https://203.0.113.10/alerts', fetchImpl: async () => ({ ok: false, status: 404 }) });
  assert.equal((await refusing.notifyWebhook(event)).sent, false);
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

test('P2 & P3 repo hygiene: optimized favicon, npm ci + routes in Dockerfile, Postgres compose, idempotent migration, consolidated CI', () => {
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
