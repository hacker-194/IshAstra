/**
 * The steps to the first scan, in order. name: the words in i18n.js; view: where to do it.
 * Only a guide: the server checks all of this again for every scan.
 */
export function setupSteps({ mfa, scope, approvals, scans }, now = Date.now()) {
  const ended = Date.parse(scope.expires_at) <= now;
  const usable = approvals.items.filter((a) => a.tenant_id === scope.workspace_id && a.scope_matches_current && !a.expired);
  const has = (status) => usable.some((a) => a.status === status);
  return [
    mfa.required && { name: 'mfa', view: 'settings', done: mfa.enabled },
    { name: ended ? 'scopeEnded' : 'scope', view: 'scopes', done: scope.configured && !ended },
    approvals.enforcement_enabled && { name: has('pending') ? 'approvalWaiting' : 'approval', view: 'approvals', done: has('approved') },
    { name: 'scan', view: 'assessments', done: scans > 0 },
  ].filter(Boolean);
}
