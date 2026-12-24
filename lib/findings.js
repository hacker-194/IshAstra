import { SLA_DAYS } from './adapters.js';

/** One spelling for a target: "a.test", "https://a.test" and "https://A.test/" are the same place. */
export function canonicalTarget(target) {
  const url = /^https?:/i.test(target) ? target : `https://${target}`;
  return URL.canParse(url) ? new URL(url).href : String(target).toLowerCase();
}

export const isOpenFinding = (f) => f.status !== 'resolved' && f.status !== 'false_positive';

/**
 * The record to store when a scan or an import reports a finding, which may be known already.
 * What people decided or wrote stays, but a resolved finding that is reported again is open again.
 */
export function recordFinding(existing, reported, now) {
  const reopened = existing?.status === 'resolved';
  const judged = !reopened && /^(human|retest)_/.test(existing?.verification);
  return {
    owner: 'unassigned',
    retest_history: [],
    first_seen: existing?.created_at ?? now, // imports of older versions stored no first_seen
    ...existing,
    ...reported,
    fix: null,
    status: reopened ? 'open' : existing?.status ?? 'open',
    verification: judged ? existing.verification : reported.verification,
    due_at: (!reopened && existing?.due_at) || now + (SLA_DAYS[reported.severity] ?? 90) * 86400,
    occurrence_count: (existing?.occurrence_count ?? 0) + 1,
    last_seen: now,
  };
}
