import test from 'node:test';
import assert from 'node:assert/strict';
import {
  meetsPlanTier,
} from '../lib/permissions.js';
import {
  computeTotpCode,
  consumeRecoveryCode,
  generateRecoveryCodes,
  generateTotpSecret,
  verifyMfaCode,
  verifyTotp,
} from '../lib/mfa.js';
import { formatAuditAsCef, formatAuditAsNdjson } from '../lib/audit_chain.js';

test('a higher tier includes the lower ones', () => {
  assert.equal(meetsPlanTier('pro', 'standard'), true);
  assert.equal(meetsPlanTier('free', 'pro'), false);
});

test('RFC 6238 TOTP MFA verifies active codes and burns scrypt recovery codes once', () => {
  const secret = generateTotpSecret();
  const nowMs = Date.now();
  const validCode = computeTotpCode(secret, Math.floor(nowMs / 1000 / 30));
  assert.equal(verifyTotp(secret, validCode, { nowMs }), true);
  assert.equal(verifyTotp(secret, '000000', { nowMs }), false);

  const { plain, hashed } = generateRecoveryCodes(3);
  assert.equal(plain.length, 3);
  assert.equal(consumeRecoveryCode(plain[0], hashed), true);
  assert.equal(hashed.filter((c) => !c.used).length, 2);
  // Reuse must fail
  assert.equal(consumeRecoveryCode(plain[0], hashed), false);
});

test('five wrong MFA codes lock one credential for five minutes', () => {
  const secret = generateTotpSecret();
  const state = { secret, recovery_codes_hashed: [] };
  const start = 1_800_000_000;
  const rightCodeAt = (now) => computeTotpCode(secret, Math.floor(now / 30));
  const wrongCodes = Array.from({ length: 5 }, () => verifyMfaCode(state, 'wrong', 'key-a', start));
  assert.deepEqual(wrongCodes.map((r) => r.retryAfter), [0, 0, 0, 0, 300]);
  assert.deepEqual(verifyMfaCode(state, rightCodeAt(start + 299), 'key-a', start + 299), { ok: false, retryAfter: 1 });
  assert.equal(verifyMfaCode(state, rightCodeAt(start), 'key-b', start).ok, true, 'other credentials are not affected');
  assert.equal(verifyMfaCode(state, rightCodeAt(start + 300), 'key-a', start + 300).ok, true);
});

test('SIEM formatters emit valid NDJSON and CEF records with escaped delimiters', () => {
  const sample = [
    {
      timestamp: 1734768000,
      event: 'scope_gate_denied',
      actor: 'tenant-1',
      actor_uid: 'key_1',
      target: 'http://evil=host.example/a|b',
      reason: 'Port 22 denied\nnewline',
      chain_hash: 'abc123def456',
    },
  ];
  const ndjson = formatAuditAsNdjson(sample);
  const parsed = JSON.parse(ndjson.trim());
  assert.equal(parsed.event, 'scope_gate_denied');

  const cef = formatAuditAsCef(sample, '4.0.2');
  assert.ok(cef.startsWith('CEF:0|IshAstra|Platform|4.0.2|scope_gate_denied|scope_gate_denied|7|'));
  assert.ok(cef.includes('dst=http://evil\\=host.example/a|b'));
  assert.ok(cef.includes(' suser=tenant-1 suid=key_1 '));
  assert.ok(!cef.includes('\nnewline'));
});
