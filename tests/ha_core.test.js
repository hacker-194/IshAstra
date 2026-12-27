import test from 'node:test';
import assert from 'node:assert/strict';
import { checkScopeGate, hostMatchesPattern } from '../lib/scope_gate.js';
import { isPrivateOrBlockedHost, normalizeDomainHost, runSafeHeaderProbe, validateExternalUrl } from '../lib/ssrf_guard.js';
import { canonicalJson, computeChainHash, verifyAuditChainEntries } from '../lib/audit_chain.js';
import { createRateLimiter } from '../lib/rate_limit.js';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';
import { issuePassport, verifyPassportToken } from '../lib/trust_network.js';
import { issueTestingPermit, verifyPermitToken } from '../ee/permits.js';

test('Scope Gate enforces default-deny, wildcards, exclusions, and allowed ports', () => {
  const scope = {
    include: ['example.com', '*.staging.example.com'],
    exclude: ['admin.staging.example.com'],
    allowed_ports: [80, 443, 8443],
  };

  assert.equal(checkScopeGate('https://example.com/health', null).allowed, false);
  assert.equal(checkScopeGate('https://example.com/health', scope).allowed, true);
  assert.equal(checkScopeGate('https://api.staging.example.com:8443/v1', scope).allowed, true);
  assert.equal(checkScopeGate('https://admin.staging.example.com/login', scope).allowed, false);
  assert.equal(checkScopeGate('https://evil.example.org/', scope).allowed, false);
  assert.equal(checkScopeGate('https://example.com:22/', scope).allowed, false);
  assert.equal(hostMatchesPattern('api.staging.example.com', '*.staging.example.com'), true);
  assert.equal(hostMatchesPattern('staging.example.com', '*.staging.example.com'), false);
});

test('SSRF Guard blocks private networks, cloud metadata, numeric IP tricks, and IPv4-mapped IPv6', async () => {
  const blockedHosts = [
    'localhost',
    '127.0.0.1',
    '10.0.0.5',
    '172.16.4.1',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '2130706433',
    '0x7f000001',
    '::1',
    'fe80::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '::ffff:a9fe:a9fe',
    '::7f00:1',
    'febf::1',
    'fd00::1',
    'ff02::1',
    '64:ff9b::a9fe:a9fe',
    '2002:7f00:1::',
    '192.0.0.192',
    '198.18.0.1',
    '100.64.0.1',
    '224.0.0.1',
    'localhost.',
  ];
  for (const h of blockedHosts) {
    assert.equal(isPrivateOrBlockedHost(h), true, `Expected ${h} to be blocked`);
  }
  for (const h of ['8.8.8.8', '93.184.216.34', '2606:4700:4700::1111', 'ffmpeg.org', 'fdic.gov', 'fc-bank.com.np', '192.0.1.1', '198.20.0.1']) {
    assert.equal(isPrivateOrBlockedHost(h), false, `Expected ${h} to be public`);
  }
  assert.equal(validateExternalUrl('http://user:pass@example.com').valid, false);
  assert.equal(validateExternalUrl('file:///etc/passwd').valid, false);
  assert.equal(validateExternalUrl('https://portal.bank.com.np/api').valid, true);
  assert.equal(normalizeDomainHost('HTTPS://Portal.Bank.com.np/login'), 'portal.bank.com.np');

  const ssrfDnsProbe = await runSafeHeaderProbe('rebind.example.com', {
    dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
  });
  assert.equal(ssrfDnsProbe.blocked, true);
  assert.equal(ssrfDnsProbe.mode, 'ssrf_blocked');

  const liveProbe = await runSafeHeaderProbe('https://example.com', {
    dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    fetch: async () => new Response('ok', {
      status: 200,
      headers: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
      },
    }),
  });
  assert.equal(liveProbe.ok, true);
  assert.equal(liveProbe.mode, 'live_checked');
  assert.equal(liveProbe.headers_score, 100);
});

test('Canonical JSON audit chain survives PostgreSQL JSONB key reordering and detects tampering', () => {
  const entryA = { timestamp: 1700000000, event: 'assessment_job', target: 'https://example.com', meta: { b: 2, a: 1 } };
  const entryBReordered = { meta: { a: 1, b: 2 }, target: 'https://example.com', event: 'assessment_job', timestamp: 1700000000 };
  assert.equal(canonicalJson(entryA), canonicalJson(entryBReordered));

  const key = 'test-hmac-secret';
  const prev = '0'.repeat(64);
  const hash1 = computeChainHash(prev, entryA, key);
  const hash2 = computeChainHash(prev, entryBReordered, key);
  assert.equal(hash1, hash2);

  const ok = verifyAuditChainEntries([{ ...entryBReordered, prev_hash: prev, chain_hash: hash1 }], key);
  assert.equal(ok.valid, true);

  const tampered = verifyAuditChainEntries([{ ...entryBReordered, event: 'tampered', prev_hash: prev, chain_hash: hash1 }], key);
  assert.equal(tampered.valid, false);
});

test('Sliding-window rate limiter enforces quota and emits standard headers', () => {
  const prevDisabled = process.env.ISHASTRA_RATE_LIMIT_DISABLED;
  delete process.env.ISHASTRA_RATE_LIMIT_DISABLED;
  try {
    const limiter = createRateLimiter({ windowMs: 60_000, max: 2, keyGenerator: () => 'client-1' });
    const runReq = () => {
      const headers = {};
      let status = 200;
      let body = null;
      let nextCalled = false;
      const res = {
        setHeader(k, v) { headers[k] = v; },
        status(s) { status = s; return res; },
        json(b) { body = b; return res; },
      };
      limiter({ ip: '1.2.3.4', get: () => '' }, res, () => { nextCalled = true; });
      return { headers, status, body, nextCalled };
    };

    const r1 = runReq();
    assert.equal(r1.nextCalled, true);
    assert.equal(r1.headers['X-RateLimit-Remaining'], '1');

    const r2 = runReq();
    assert.equal(r2.nextCalled, true);
    assert.equal(r2.headers['X-RateLimit-Remaining'], '0');

    const r3 = runReq();
    assert.equal(r3.nextCalled, false);
    assert.equal(r3.status, 429);
    assert.ok(r3.headers['Retry-After']);
  } finally {
    if (prevDisabled !== undefined) process.env.ISHASTRA_RATE_LIMIT_DISABLED = prevDisabled;
  }
});

test('Nepali dates are exact, follow the day in Nepal and end where the calendar is not published yet', () => {
  const known = {
    '2015-04-25T12:00:00Z': '2072 Baisakh 12 BS', // Gorkha earthquake
    '2015-09-20T12:00:00Z': '2072 Ashwin 3 BS', // Constitution Day
    '2023-04-14T00:00:00Z': '2080 Baisakh 1 BS',
    '2026-04-13T18:14:00Z': '2082 Chaitra 30 BS',
    '2026-04-13T18:15:00Z': '2083 Baisakh 1 BS', // midnight in Kathmandu
    '2013-04-14T00:00:00Z': '2070 Baisakh 1 BS',
  };
  for (const [iso, bs] of Object.entries(known)) assert.equal(formatBikramSambat(new Date(iso)), bs, iso);
  assert.equal(formatBikramSambat(new Date('2015-09-20T12:00:00Z'), 'ne'), '२०७२ असोज ३ वि.सं.');
  for (const outside of ['2013-04-13T00:00:00Z', '2027-04-14T00:00:00Z', 'nonsense']) assert.equal(formatBikramSambat(new Date(outside)), null, outside);
});

test('Trust Network signatures verify end-to-end', () => {
  const p = issuePassport({
    orgName: 'Unit Test Bank',
    domain: 'bank.example.com',
    signals: { scope_authorized: true, recent_assessment: true, mfa_enabled: true },
  });
  assert.equal(verifyPassportToken(p.token).valid, true);

  const prm = issueTestingPermit({
    testerName: 'Alice',
    hosts: ['bank.example.com'],
    emergencyContact: 'soc@bank.example.com',
  });
  assert.equal(verifyPermitToken(prm.token, new Set()).valid, true);
  assert.equal(verifyPermitToken(prm.token, new Set([prm.id])).valid, false);
});
