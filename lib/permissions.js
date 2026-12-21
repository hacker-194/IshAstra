export const TIER_ORDER = ['free', 'standard', 'pro', 'enterprise', 'unlimited'];

export const ORG_ROLES = new Set(['viewer', 'team_member', 'org_member', 'team_lead', 'org_admin']);

export const ORG_ROLE_RANK = {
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

export function canAccessTenantRecord(actorTenant, recordTenantId) {
  if (!actorTenant) return false;
  if (actorTenant.admin) return true;
  if (!recordTenantId) return true;
  return actorTenant.tenant_id === recordTenantId;
}
