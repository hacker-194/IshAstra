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
  openMfaState,
  sealMfaState,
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
  assert.equal(verifyTotp(secret, validCode, { nowMs }), Math.floor(nowMs / 30_000), 'names the time step of the code');
  assert.equal(verifyTotp(secret, '000000', { nowMs }), 0);
  for (const missing of [null, '', 'sealed:text']) {
    assert.equal(verifyTotp(missing, computeTotpCode(missing, Math.floor(nowMs / 30_000)), { nowMs }), 0, 'without a readable secret no code is right');
  }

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

test('an authenticator code works once, and so does every older one', () => {
  const secret = generateTotpSecret();
  const state = { secret, recovery_codes_hashed: [] };
  const now = 1_800_000_000;
  const codeAt = (time) => computeTotpCode(secret, Math.floor(time / 30));
  assert.equal(verifyMfaCode(state, codeAt(now), 'key-a', now).ok, true);
  assert.deepEqual(verifyMfaCode(state, codeAt(now), 'key-b', now + 5), { ok: false, reused: true });
  assert.deepEqual(verifyMfaCode(state, codeAt(now - 30), 'key-b', now + 5), { ok: false, reused: true });
  assert.equal(verifyMfaCode(state, codeAt(now + 30), 'key-b', now + 5).ok, true, 'the next code');
});

test('a stored second factor can only be read with the key and for its own workspace', () => {
  const state = { enabled: true, secret: generateTotpSecret(), pending_secret: null, recovery_codes_hashed: [] };
  const stored = sealMfaState(state, 'bank-a', 'master-key');
  assert.ok(!JSON.stringify(stored).includes(state.secret));
  assert.deepEqual(openMfaState(stored, 'bank-a', 'master-key'), state);
  assert.deepEqual(sealMfaState(stored, 'bank-a', 'master-key'), stored, 'is not sealed twice');
  assert.deepEqual(openMfaState(state, 'bank-a', 'master-key'), state, 'rows of earlier releases');
  for (const [owner, key] of [['bank-b', 'master-key'], ['bank-a', 'other-key']]) {
    assert.deepEqual(openMfaState(stored, owner, key), stored, 'stays sealed, so the right key can still open it');
  }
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
