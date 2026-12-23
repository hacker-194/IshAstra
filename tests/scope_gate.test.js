import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkScopeGate, hostMatchesPattern, loadScopeFromFile } from '../lib/scope_gate.js';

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

test('an empty port list means the default web ports, not every port', () => {
  const scope = { include: ['app.example.test'], allowed_ports: [] };
  assert.equal(checkScopeGate('https://app.example.test/', scope).allowed, true);
  assert.equal(checkScopeGate('https://app.example.test:22/', scope).allowed, false);
});
