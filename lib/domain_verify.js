import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { normalizeDomainHost } from './ssrf_guard.js';

const DOMAIN_VERIFY_PREFIX = 'ishastra-verify=';
const DOMAIN_VERIFY_RECORD_PREFIX = '_ishastra.';

export function createDomainChallenge({ domain, tenantId, ttlDays = 30 }) {
  const host = normalizeDomainHost(domain);
  if (!host || host === 'localhost' || /^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    return { ok: false, status: 400, detail: 'A valid DNS domain name is required for ownership verification' };
  }
  const token = `${DOMAIN_VERIFY_PREFIX}${crypto.randomBytes(16).toString('hex')}`;
  const now = Math.floor(Date.now() / 1000);
  const expiresDays = Math.min(365, Math.max(1, Number(ttlDays) || 30));
  const record = {
    id: `dom_${crypto.randomBytes(6).toString('hex')}`,
    tenant_id: tenantId,
    domain: host,
    txt_host: `${DOMAIN_VERIFY_RECORD_PREFIX}${host}`,
    txt_value: token,
    status: 'pending',
    verified_at: null,
    verified_via: null,
    expires_at: now + expiresDays * 86400,
    created_at: now,
    updated_at: now,
    note: 'DNS TXT verification supports, but does not replace, written customer approval.',
  };
  return { ok: true, record };
}

/**
 * Verifies ownership of a domain via DNS TXT record lookup.
 * Supports pluggable resolveTxt for deterministic unit testing against local fixtures.
 */
export async function verifyDomainOwnership(record, { resolveTxt = dns.resolveTxt } = {}) {
  if (!record || !record.domain || !record.txt_value) {
    return { verified: false, reason: 'Invalid domain verification record' };
  }
  if (record.expires_at * 1000 <= Date.now()) {
    return { verified: false, reason: 'This DNS record has expired. Create a new one.' };
  }
  const candidates = [record.txt_host || `${DOMAIN_VERIFY_RECORD_PREFIX}${record.domain}`, record.domain];
  const checked = [];
  for (const lookupHost of candidates) {
    checked.push(lookupHost);
    try {
      const rows = await resolveTxt(lookupHost);
      const flattened = (rows || []).map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)).trim());
      if (flattened.some((txt) => txt === record.txt_value)) {
        const now = Math.floor(Date.now() / 1000);
        return {
          verified: true,
          checked_hosts: checked,
          verified_via: lookupHost,
          verified_at: now,
          supports_not_replaces_approval: true,
        };
      }
    } catch (err) {
      if (err?.code === 'ENODATA' || err?.code === 'ENOTFOUND' || err?.code === 'ESERVFAIL') {
        continue;
      }
      return {
        verified: false,
        checked_hosts: checked,
        reason: `DNS lookup failed for ${lookupHost}: ${err?.code || err?.message || 'unknown_error'}`,
      };
    }
  }
  return {
    verified: false,
    checked_hosts: checked,
    reason: `The TXT record was not found at ${candidates.join(' or ')}. A new record can take some hours to appear.`,
  };
}
