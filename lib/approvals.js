import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';
import { checkScopeGate } from './scope_gate.js';

export const APPROVAL_STATUSES = Object.freeze({
  PENDING: 'pending',
  APPROVED: 'approved',
  REJECTED: 'rejected',
  REVOKED: 'revoked',
});

export const VALID_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']);

export function normalizeStringList(raw, { lower = true, max = 50 } = {}) {
  const arr = Array.isArray(raw) ? raw : String(raw || '').split(/[\n,]+/);
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    let val = String(item || '').trim();
    if (!val) continue;
    if (lower) val = val.toLowerCase();
    if (seen.has(val)) continue;
    seen.add(val);
    out.push(val);
    if (out.length >= max) break;
  }
  return out;
}

export function normalizePorts(raw) {
  const arr = Array.isArray(raw) ? raw : String(raw || '').split(/[\n,]+/);
  const set = new Set();
  for (const item of arr) {
    const n = Number(String(item).trim());
    if (Number.isInteger(n) && n >= 1 && n <= 65535) set.add(n);
  }
  return Array.from(set).sort((a, b) => a - b);
}

export function computeScopeApprovalHash(scopeDoc) {
  if (!scopeDoc || typeof scopeDoc !== 'object') return null;
  const canonical = {
    include: normalizeStringList(scopeDoc.include || [], { lower: true, max: 200 }).sort(),
    exclude: normalizeStringList(scopeDoc.exclude || [], { lower: true, max: 200 }).sort(),
    allowed_ports: normalizePorts(scopeDoc.allowed_ports?.length ? scopeDoc.allowed_ports : [80, 443]),
    expires_at: scopeDoc.expires_at ? String(scopeDoc.expires_at) : null,
  };
  return crypto.createHash('sha256').update(canonicalJson(canonical)).digest('hex');
}

export function createApprovalRequest({
  tenantId,
  requesterId,
  requesterName = '',
  approverEmail,
  approverName = '',
  targets,
  exclude = [],
  allowedPorts = [80, 443],
  methods = ['GET', 'HEAD'],
  expiresAt,
  justification = '',
  scopeDoc = null,
}) {
  const cleanTargets = normalizeStringList(targets, { lower: true, max: 100 });
  if (!cleanTargets.length) {
    return { ok: false, status: 400, detail: 'At least one target host or URL pattern is required' };
  }
  const cleanPorts = normalizePorts(allowedPorts);
  if (!cleanPorts.length) {
    return { ok: false, status: 400, detail: 'At least one valid port (1-65535) is required' };
  }
  const cleanMethods = normalizeStringList(methods, { lower: false, max: 10 })
    .map((m) => m.toUpperCase())
    .filter((m) => VALID_HTTP_METHODS.has(m));
  if (!cleanMethods.length) {
    return { ok: false, status: 400, detail: 'At least one valid HTTP method is required' };
  }
  const cleanApprover = String(approverEmail || '').trim().toLowerCase();
  if (!cleanApprover || !cleanApprover.includes('@')) {
    return { ok: false, status: 400, detail: 'A valid named customer approver_email is required' };
  }
  const parsedExpiry = Date.parse(String(expiresAt || ''));
  if (!Number.isFinite(parsedExpiry) || parsedExpiry <= Date.now()) {
    return { ok: false, status: 400, detail: 'expires_at must be a valid future ISO timestamp' };
  }

  const normalizedScope = {
    include: cleanTargets,
    exclude: normalizeStringList(exclude, { lower: true, max: 100 }),
    allowed_ports: cleanPorts,
    expires_at: new Date(parsedExpiry).toISOString(),
  };

  const now = Math.floor(Date.now() / 1000);
  const approval = {
    id: `apr_${crypto.randomBytes(6).toString('hex')}`,
    tenant_id: tenantId,
    status: APPROVAL_STATUSES.PENDING,
    requester_id: String(requesterId || tenantId),
    requester_name: String(requesterName || requesterId || '').slice(0, 140),
    approver_email: cleanApprover,
    approver_name: String(approverName || '').slice(0, 140),
    targets: normalizedScope.include,
    exclude: normalizedScope.exclude,
    allowed_ports: normalizedScope.allowed_ports,
    methods: cleanMethods.sort(),
    expires_at: normalizedScope.expires_at,
    justification: String(justification || '').slice(0, 1000),
    scope_hash: computeScopeApprovalHash(scopeDoc || normalizedScope),
    approval_scope_hash: computeScopeApprovalHash(normalizedScope),
    decision_note: '',
    decided_by: null,
    decided_at: null,
    revoked_at: null,
    created_at: now,
    updated_at: now,
  };
  return { ok: true, approval };
}

export function decideApprovalRequest(approval, {
  decision,
  actorId,
  actorEmail = '',
  note = '',
  requireIndependentApprover = false,
}) {
  if (!approval) return { ok: false, status: 404, detail: 'Approval request not found' };
  if (approval.status !== APPROVAL_STATUSES.PENDING) {
    return { ok: false, status: 409, detail: `Approval is already ${approval.status}` };
  }
  const normalizedDecision = String(decision || '').trim().toLowerCase();
  if (normalizedDecision !== 'approve' && normalizedDecision !== 'reject') {
    return { ok: false, status: 400, detail: "decision must be 'approve' or 'reject'" };
  }
  const cleanEmail = String(actorEmail || '').trim().toLowerCase();
  if (requireIndependentApprover && String(actorId) === String(approval.requester_id)) {
    return { ok: false, status: 403, detail: 'Independent customer approver must differ from the requester' };
  }
  if (normalizedDecision === 'approve' && Date.parse(approval.expires_at) <= Date.now()) {
    return { ok: false, status: 400, detail: 'Approval request has already expired' };
  }

  const now = Math.floor(Date.now() / 1000);
  approval.status = normalizedDecision === 'approve' ? APPROVAL_STATUSES.APPROVED : APPROVAL_STATUSES.REJECTED;
  approval.decision_note = String(note || '').slice(0, 1000);
  approval.decided_by = cleanEmail || String(actorId || 'approver');
  approval.decided_at = now;
  approval.updated_at = now;
  return { ok: true, approval };
}

export function revokeApprovalRequest(approval, { actorId, reason = '' }) {
  if (!approval) return { ok: false, status: 404, detail: 'Approval request not found' };
  if (approval.status === APPROVAL_STATUSES.REVOKED) {
    return { ok: true, approval };
  }
  const now = Math.floor(Date.now() / 1000);
  approval.status = APPROVAL_STATUSES.REVOKED;
  approval.revoked_by = String(actorId || 'approver');
  approval.revoke_reason = String(reason || '').slice(0, 500);
  approval.revoked_at = now;
  approval.updated_at = now;
  return { ok: true, approval };
}

/**
 * Finds a valid, non-expired, scope-matching customer approval for a target scan.
 * Any workspace scope change invalidates prior approvals via scope_hash mismatch.
 */
export function findMatchingApproval(approvalsList, { target, scopeDoc, method = 'GET', nowMs = Date.now() }) {
  const currentScopeHash = computeScopeApprovalHash(scopeDoc);
  const reqMethod = String(method || 'GET').toUpperCase();
  const candidates = (approvalsList || []).filter((a) => {
    if (!a || a.status !== APPROVAL_STATUSES.APPROVED) return false;
    const expMs = Date.parse(String(a.expires_at || ''));
    if (!Number.isFinite(expMs) || expMs <= nowMs) return false;
    if (currentScopeHash && a.scope_hash && a.scope_hash !== currentScopeHash) return false;
    if (Array.isArray(a.methods) && a.methods.length && !a.methods.includes(reqMethod)) return false;
    const gate = checkScopeGate(target, {
      include: a.targets || [],
      exclude: a.exclude || [],
      allowed_ports: a.allowed_ports || [80, 443],
      expires_at: a.expires_at,
    }, { nowMs });
    return gate.allowed;
  });

  if (!candidates.length) {
    return { approved: false, reason: 'No valid, non-expired customer approval matches the current scope and target.' };
  }
  candidates.sort((a, b) => (b.decided_at || 0) - (a.decided_at || 0));
  return { approved: true, approval: candidates[0] };
}
