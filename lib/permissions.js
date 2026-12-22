export const TIER_ORDER = ['free', 'standard', 'pro', 'enterprise', 'unlimited'];

export const ORG_ROLES = new Set(['viewer', 'team_member', 'org_member', 'team_lead', 'org_admin']);

const ORG_ROLE_RANK = {
  viewer: 0,
  team_member: 1,
  org_member: 2,
  team_lead: 3,
  org_admin: 4,
};

export const VALID_MEMBER_STATUSES = new Set(['active', 'inactive', 'invited', 'suspended']);

export function resolveOrgRole(membershipsIterable, tenantsMap, userId, orgId) {
  if (!userId || !orgId) return null;
  for (const m of membershipsIterable) {
    if (m.org_id === orgId && m.user_id === userId && m.status === 'active') {
      return m.role;
    }
  }
  return tenantsMap?.get?.(userId)?.admin ? 'org_admin' : null;
}

export function hasMinimumRole(role, requiredRole) {
  const actorRank = ORG_ROLE_RANK[role];
  const reqRank = ORG_ROLE_RANK[requiredRole];
  if (actorRank === undefined || reqRank === undefined) return false;
  return actorRank >= reqRank;
}

export function canAssignRole(actorRole, targetRole) {
  if (!ORG_ROLES.has(targetRole)) {
    return { allowed: false, reason: `Invalid role: ${targetRole}` };
  }
  const actorRank = ORG_ROLE_RANK[actorRole];
  const targetRank = ORG_ROLE_RANK[targetRole];
  if (actorRank === undefined) {
    return { allowed: false, reason: 'Caller holds no valid organization role' };
  }
  if (actorRank < targetRank) {
    return { allowed: false, reason: `Role ${actorRole} cannot assign ${targetRole}` };
  }
  return { allowed: true };
}

export function meetsPlanTier(currentTier, requiredTier) {
  const currIdx = TIER_ORDER.indexOf(String(currentTier || '').toLowerCase());
  const reqIdx = TIER_ORDER.indexOf(String(requiredTier || '').toLowerCase());
  if (currIdx === -1 || reqIdx === -1) return false;
  return currIdx >= reqIdx;
}

export const API_KEY_ROLES = new Set(['viewer', 'operator', 'policy_manager', 'approver', 'admin']);

export const API_KEY_ROLE_RANK = Object.freeze({
  viewer: 0,
  operator: 1,
  policy_manager: 2,
  approver: 3,
  admin: 4,
});

export const PERMISSIONS = Object.freeze({
  READ: 'read',
  ASSESS_RUN: 'assess:run',
  POLICY_WRITE: 'policy:write',
  SCOPE_WRITE: 'scope:write',
  PERMIT_WRITE: 'permit:write',
  API_KEY_MANAGE: 'api_key:manage',
});

export const ROLE_PERMISSIONS = Object.freeze({
  viewer: [PERMISSIONS.READ],
  operator: [PERMISSIONS.READ, PERMISSIONS.ASSESS_RUN],
  policy_manager: [PERMISSIONS.READ, PERMISSIONS.ASSESS_RUN, PERMISSIONS.POLICY_WRITE],
  approver: [
    PERMISSIONS.READ,
    PERMISSIONS.ASSESS_RUN,
    PERMISSIONS.POLICY_WRITE,
    PERMISSIONS.SCOPE_WRITE,
    PERMISSIONS.PERMIT_WRITE,
    PERMISSIONS.API_KEY_MANAGE,
  ],
  admin: [
    PERMISSIONS.READ,
    PERMISSIONS.ASSESS_RUN,
    PERMISSIONS.POLICY_WRITE,
    PERMISSIONS.SCOPE_WRITE,
    PERMISSIONS.PERMIT_WRITE,
    PERMISSIONS.API_KEY_MANAGE,
  ],
});

export function normalizeKeyRole(role, fallback = 'operator') {
  const clean = String(role || '').trim().toLowerCase();
  return API_KEY_ROLES.has(clean) ? clean : fallback;
}

export function getPermissionsForRole(role) {
  const r = normalizeKeyRole(role, 'viewer');
  return [...(ROLE_PERMISSIONS[r] || [])];
}

export function hasPermission(principalRole, permission) {
  if (!permission) return false;
  const r = normalizeKeyRole(principalRole, '');
  if (!r) return false;
  return Boolean(ROLE_PERMISSIONS[r]?.includes(permission));
}

export function canAssignKeyRole(actorRole, targetRole) {
  const cleanTarget = String(targetRole || '').trim().toLowerCase();
  if (!API_KEY_ROLES.has(cleanTarget)) {
    return { allowed: false, status: 400, reason: `Invalid API key role: ${targetRole}` };
  }
  const actorRank = API_KEY_ROLE_RANK[actorRole];
  const targetRank = API_KEY_ROLE_RANK[cleanTarget];
  if (actorRank === undefined) {
    return { allowed: false, status: 403, reason: 'Caller holds no valid role' };
  }
  if (cleanTarget === 'admin' && actorRole !== 'admin') {
    return { allowed: false, status: 403, reason: 'Only a platform administrator can issue admin keys' };
  }
  if (actorRank < targetRank) {
    return { allowed: false, status: 403, reason: `Role '${actorRole}' cannot issue a key with role '${cleanTarget}'` };
  }
  return { allowed: true };
}

const TIER_ENTITLEMENTS = Object.freeze({
  free: { max_tenants: 1, max_targets: 10 },
  standard: { max_tenants: 3, max_targets: 50 },
  pro: { max_tenants: 10, max_targets: 250 },
  enterprise: { max_tenants: 50, max_targets: 1000 },
  unlimited: { max_tenants: 9999, max_targets: 99999 },
});

export function getEntitlementsForTier(tier) {
  const key = String(tier || 'free').trim().toLowerCase();
  return { ...(TIER_ENTITLEMENTS[key] || TIER_ENTITLEMENTS.free) };
}


