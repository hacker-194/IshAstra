import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  checkScopeGate,
  hostMatchesPattern,
  isHostAllowedInScope,
  loadScopeFromFile,
  narrowScopeWithPolicy,
  normalizeCidr,
} from '../lib/scope_gate.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('Scope Gate enforces case-insensitive matching, trailing dot normalization, and IPv6 brackets', () => {
  assert.equal(hostMatchesPattern('API.Bank.COM.NP.', 'api.bank.com.np'), true);
  assert.equal(hostMatchesPattern('sub.staging.bank.com.np', '*.staging.bank.com.np'), true);
  assert.equal(hostMatchesPattern('staging.bank.com.np', '*.staging.bank.com.np'), false);
  assert.equal(hostMatchesPattern('[2001:db8::1]', '2001:db8::1'), true);
  assert.equal(hostMatchesPattern('', 'example.com'), false);
  assert.equal(hostMatchesPattern('example.com', '*.'), false);
});

test('Scope Gate rejects unsupported protocols, missing hosts, invalid ports, and exclusions', () => {
  const scope = {
    include: ['portal.bank.com.np', '*.sandbox.bank.com.np'],
    exclude: ['admin.sandbox.bank.com.np', 'portal.bank.com.np'],
    allowed_ports: [443, 8443],
  };

  // Explicit exclusion overrides include
  const excludedRoot = checkScopeGate('https://portal.bank.com.np/login', scope);
  assert.equal(excludedRoot.allowed, false);
  assert.match(excludedRoot.reason, /excluded/i);

  const excludedSub = checkScopeGate('https://admin.sandbox.bank.com.np/', scope);
  assert.equal(excludedSub.allowed, false);

  // Valid wildcard subdomain on allowed custom HTTPS port
  const allowed = checkScopeGate('https://api.sandbox.bank.com.np:8443/v1', scope);
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.host, 'api.sandbox.bank.com.np');
  assert.equal(allowed.port, 8443);

  // Port 80 default not permitted when allowed_ports is [443, 8443]
  const deniedPort = checkScopeGate('http://api.sandbox.bank.com.np/', scope);
  assert.equal(deniedPort.allowed, false);
  assert.match(deniedPort.reason, /Port 80/);

  // Non-HTTP protocols rejected fail-closed
  assert.equal(checkScopeGate('ftp://api.sandbox.bank.com.np/file', scope).allowed, false);
  assert.equal(checkScopeGate('javascript:alert(1)', scope).allowed, false);
  assert.equal(checkScopeGate('not-a-valid-url', scope).allowed, false);
});

test('loadScopeFromFile fails closed with no default scope file and loads explicit paths only', () => {
  const unset = loadScopeFromFile(ROOT_DIR, '');
  assert.equal(unset.source, 'none');
  assert.equal(unset.doc, null);

  const explicit = loadScopeFromFile(ROOT_DIR, 'scope.example.json');
  assert.equal(explicit.source, 'scope.example.json');
  assert.ok(Array.isArray(explicit.doc?.include));
  assert.ok(explicit.doc.include.length >= 1);
  assert.equal(explicit.doc.auth, undefined, 'Example scope template must not ship sample credentials');

  const missing = loadScopeFromFile(ROOT_DIR, 'non-existent-scope-999.json');
  assert.equal(missing.doc, null);
});

test('an exclusion nobody can match stops every scan instead of being ignored', () => {
  const unreadable = [
    'http://127.0.0.1:8080/', '127.0.0.1:8080', '127.0.0.1/admin', '127.0.0.*', '127.0.0.x', '127.0.x.x',
    '127.0.0.1-20', '127.0.0.1 # production', '127.0.0.1, 10.0.0.1',
  ];
  for (const pattern of unreadable) {
    const gate = checkScopeGate('http://127.0.0.1/', { include: ['127.0.0.1'], exclude: ['10.0.0.1', pattern] });
    assert.equal(gate.allowed, false, pattern);
    assert.ok(gate.reason.includes(`'${pattern}'`), 'the reason names the entry to correct');
  }
  assert.equal(checkScopeGate('http://127.0.0.1/', { include: ['127.0.0.1'], exclude: ['', null] }).allowed, true);
});

test('an exclusion written as text instead of a list still counts', () => {
  const scope = { include: ['127.0.0.1'], exclude: '127.0.0.1' };
  assert.equal(checkScopeGate('http://127.0.0.1/', scope).allowed, false);
  assert.deepEqual(narrowScopeWithPolicy(scope, { exclude: '10.0.0.1' }).scopeDoc.exclude, ['127.0.0.1', '10.0.0.1']);
  assert.equal(checkScopeGate('http://127.0.0.1/', { include: ['127.0.0.1'], allowed_ports: '80' }).allowed, true);
});

test('names and addresses match however they are written', () => {
  const same = [
    ['https://भुक्तानी.example.test/', 'भुक्तानी.example.test'],
    ['https://xn--11b4amr1gnc1h.example.test/', 'भुक्तानी.example.test'],
    ['https://भुक्तानी.example.test/', 'XN--11B4AMR1GNC1H.example.test.'],
    ['https://a.भुक्तानी.example.test/', '*.भुक्तानी.example.test'],
    ['https://[2001:db8:0:0::1]/', '2001:DB8::1'],
    ['https://127.0.0.1/', '127.1'],
    ['https://163.com/', '163.com'],
  ];
  for (const [target, pattern] of same) {
    assert.equal(checkScopeGate(target, { include: [pattern] }).allowed, true, `${pattern} includes ${target}`);
    const host = new URL(target).hostname;
    assert.match(checkScopeGate(target, { include: [host], exclude: [pattern] }).reason, /excluded/, `${pattern} excludes ${target}`);
  }
});

test('narrowing twice keeps every earlier limit, also for name lookups', () => {
  const workspace = { program: 'Contract 12', include: ['*.example.test'], allowed_ports: [443, 8443] };
  const policy = narrowScopeWithPolicy(workspace, { include: ['app.example.test', 'app.other.test'], allowed_ports: [443] });
  const approval = narrowScopeWithPolicy(policy.scopeDoc, { include: ['app.example.test', 'api.example.test', 'app.other.test'] });
  const reachable = (host) => isHostAllowedInScope(host, approval.scopeDoc).allowed;
  assert.equal(reachable('app.example.test'), true);
  assert.equal(reachable('api.example.test'), false, 'the policy does not name it');
  assert.equal(reachable('app.other.test'), false, 'the workspace scope does not name it');
  assert.equal(checkScopeGate('https://app.example.test:8443/', approval.scopeDoc).allowed, false);
  assert.equal(approval.scopeDoc.program, 'Contract 12', 'a proof of fix names the scope');
});

test('a target address may not carry a user name or password', () => {
  for (const target of ['https://tess@app.example.test/', 'https://tess:pw@app.example.test/', 'https://:pw@app.example.test/']) {
    assert.match(checkScopeGate(target, { include: ['app.example.test'] }).reason, /user name/);
  }
});

test('an empty port list means the default web ports, not every port', () => {
  const scope = { include: ['app.example.test'], allowed_ports: [] };
  assert.equal(checkScopeGate('https://app.example.test/', scope).allowed, true);
  assert.equal(checkScopeGate('https://app.example.test:22/', scope).allowed, false);
});

test('a CIDR include authorizes every address in the range, and a CIDR exclusion carves one out', () => {
  assert.equal(hostMatchesPattern('203.0.113.42', '203.0.113.0/24'), true);
  assert.equal(hostMatchesPattern('203.0.114.42', '203.0.113.0/24'), false);
  assert.equal(hostMatchesPattern('203.0.113.7', '203.0.113.7/32'), true);
  assert.equal(hostMatchesPattern('203.0.113.8', '203.0.113.7/32'), false);
  assert.equal(hostMatchesPattern('example.com', '203.0.113.0/24'), false);
  assert.equal(normalizeCidr('203.0.113.42/24'), '203.0.113.0/24', 'host bits are dropped to the network address');
  assert.equal(normalizeCidr('203.0.113.0/33'), null, 'a prefix over 32 is not a CIDR');
  assert.equal(normalizeCidr('203.0.113.0'), null, 'a bare address is not a CIDR');

  const scope = { include: ['203.0.113.0/24', '*.corp.test'], exclude: ['203.0.113.1', '*.admin.corp.test'] };
  const inScope = (t) => checkScopeGate(t, scope).allowed;
  assert.equal(inScope('https://203.0.113.50/'), true);
  assert.equal(inScope('https://203.0.113.1/'), false, 'host excluded by exact address');
  assert.equal(inScope('https://203.0.114.5/'), false, 'host outside the CIDR');
  assert.equal(inScope('https://web.corp.test/'), true);
  assert.equal(inScope('https://dc.admin.corp.test/'), false, 'host excluded by wildcard');
});
