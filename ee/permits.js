// Testing permits. This file is covered by ee/LICENSE.
import crypto from 'node:crypto';
import { formatBikramSambat } from '../public/js/bikram_sambat.js';
import { signToken, verifyToken } from '../lib/trust_network.js';

/**
 * Issues a cryptographically signed Safe-Harbor Digital Testing Permit
 * proving exact hosts, tester identity, legal basis, and time window.
 */
export function issueTestingPermit({
  program,
  issuedBy,
  workspace,
  testerName,
  testerOrg,
  hosts = [],
  validHours = 72,
  notAfter = Infinity,
  rulesOfEngagement = 'Non-destructive testing only. No denial-of-service, no data exfiltration, stop immediately on sensitive PII.',
  emergencyContact,
}) {
  const permitId = `prm_${crypto.randomBytes(5).toString('hex')}`;
  const issuedAt = Math.floor(Date.now() / 1000);
  const clampedHours = Math.max(1, Math.min(24 * 365, Number(validHours) || 72));
  const validUntil = Math.min(issuedAt + clampedHours * 3600, notAfter);
  const payload = {
    permit_id: permitId,
    program: String(program || 'Authorized Security Assessment').trim(),
    issued_by: String(issuedBy || 'CISO Office').trim(),
    workspace, // who really issued it; the field above is free text
    tester_name: String(testerName || '').trim(),
    tester_org: String(testerOrg || 'Independent Researcher').trim(),
    hosts: Array.isArray(hosts) ? hosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean) : [],
    valid_from: issuedAt,
    valid_until: validUntil,
    valid_from_bs: formatBikramSambat(new Date(issuedAt * 1000), 'en'),
    valid_until_bs: formatBikramSambat(new Date(validUntil * 1000), 'en'),
    rules_of_engagement: String(rulesOfEngagement || '').trim(),
    emergency_contact: String(emergencyContact || '').trim(),
    status: 'active',
  };
  const token = signToken('PERMIT', payload);
  return {
    id: permitId,
    ...payload,
    token,
    revoked_at: null,
  };
}

export function verifyPermitToken(token, revokedSet = new Set()) {
  const res = verifyToken('PERMIT', token);
  if (res.valid && res.payload?.permit_id && revokedSet.has(res.payload.permit_id)) {
    return {
      valid: false,
      reason: 'REVOKED: This permit was revoked by the organization that issued it.',
      payload: res.payload,
    };
  }
  return res;
}
