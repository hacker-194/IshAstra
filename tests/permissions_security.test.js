import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canAccessTenantRecord,
  canAssignRole,
  hasMinimumRole,
  meetsPlanTier,
  resolveOrgRole,
} from '../lib/permissions.js';
import {
  computeTotpCode,
  consumeRecoveryCode,
  generateRecoveryCodes,
  generateTotpSecret,
  verifyTotp,
} from '../lib/mfa.js';
import { issueSignedLicense, verifySignedLicense } from '../lib/licensing.js';
import { formatAuditAsCef, formatAuditAsNdjson } from '../lib/audit_chain.js';

test('RBAC permissions enforce rank hierarchy and prevent privilege escalation', () => {
  assert.equal(hasMinimumRole('org_admin', 'team_lead'), true);
  assert.equal(hasMinimumRole('viewer', 'team_member'), false);
  assert.equal(canAssignRole('team_lead', 'org_admin').allowed, false);
  assert.equal(canAssignRole('team_lead', 'org_member').allowed, true);
  assert.equal(canAssignRole('org_admin', 'super_root').allowed, false);

  const memberships = [
    { org_id: 'org_1', user_id: 'u_lead', role: 'team_lead', status: 'active' },
    { org_id: 'org_1', user_id: 'u_suspended', role: 'org_admin', status: 'suspended' },
  ];
  const tenantsMap = new Map([['admin', { tenant_id: 'admin', admin: true }]]);

  assert.equal(resolveOrgRole(memberships, tenantsMap, 'u_lead', 'org_1'), 'team_lead');
  assert.equal(resolveOrgRole(memberships, tenantsMap, 'u_suspended', 'org_1'), null);
  assert.equal(resolveOrgRole(memberships, tenantsMap, 'admin', 'org_1'), 'org_admin');

  assert.equal(meetsPlanTier('pro', 'standard'), true);
  assert.equal(meetsPlanTier('free', 'pro'), false);
  assert.equal(canAccessTenantRecord({ tenant_id: 'bank-a', admin: false }, 'bank-a'), true);
  assert.equal(canAccessTenantRecord({ tenant_id: 'bank-a', admin: false }, 'bank-b'), false);
  assert.equal(canAccessTenantRecord({ tenant_id: 'admin', admin: true }, 'bank-b'), true);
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

test('Offline signed licenses detect tampering and malformed keys', () => {
  const issued = issueSignedLicense({ orgName: 'Himalayan Demo Bank', planId: 'nepal-starter', validDays: 365 });
  const ok = verifySignedLicense(issued.license_key);
  assert.equal(ok.valid, true);
  assert.equal(ok.payload.org_name, 'Himalayan Demo Bank');
  assert.equal(ok.payload.plan_id, 'nepal-starter');
  assert.equal(ok.payload.seats, 10);

  const badSig = issued.license_key.slice(0, -2) + (issued.license_key.endsWith('ab') ? 'cd' : 'ab');
  assert.equal(verifySignedLicense(badSig).valid, false);

  const parts = issued.license_key.split('.');
  const tamperedPayload = Buffer.from(JSON.stringify({ ...ok.payload, seats: 9999 })).toString('base64url');
  assert.equal(verifySignedLicense(`${parts[0]}.${tamperedPayload}.${parts[2]}`).valid, false);
  assert.equal(verifySignedLicense('NOT-A-VALID-KEY').valid, false);
});

test('SIEM formatters emit valid NDJSON and CEF records with escaped delimiters', () => {
  const sample = [
    {
      timestamp: 1734768000,
      event: 'scope_gate_denied',
      actor: 'tenant-1',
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
  assert.ok(!cef.includes('\nnewline'));
});
