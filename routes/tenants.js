import { API_KEY_ROLES, TIER_ORDER } from '../lib/permissions.js';
import { deleteUsers } from '../src/db/store.ts';
import { httpError } from '../lib/http_error.js';
import { mfaRecordId } from '../lib/mfa.js';

export function registerTenantRoutes(app, ctx) {
  const {
    ADMIN_FIREBASE_EMAILS,
    appendAudit,
    assets,
    commitWorkspaceChanges,
    dbActive,
    dbCollections,
    deletedTenants,
    deleteRecords,
    isAdmin,
    jobs,
    mfaStates,
    requireAdmin,
    requireAuth,
    requireMfaIfEnforced,
    tenants,
    trackDbWrite,
    visibleValues,
    workspaceOfMember,
  } = ctx;

  app.get('/api/tenants', requireAuth, (req, res) => {
    const scopeTenants = isAdmin(req) ? Array.from(tenants.values()) : [req.tenant];
    const visibleAssets = visibleValues(assets, req);
    const items = scopeTenants.map((t) => ({
      ...t,
      assessment_count: Array.from(jobs.values()).filter((j) => j.tenant_id === t.tenant_id).length,
      asset_count: visibleAssets.filter((a) => a.tenant_id === t.tenant_id).length,
    }));
    const map = Object.fromEntries(items.map((t) => [t.tenant_id, {
      tier: t.tier, active: t.active, admin: t.admin, scope: t.scope,
    }]));
    res.json({ requesting_tenant: req.tenant.tenant_id, tiers: TIER_ORDER, tenants: map, items });
  });

  function readMembers(members, tenant) {
    if (!members || typeof members !== 'object' || Array.isArray(members)) throw httpError(400, 'members must be an object of e-mail addresses and roles');
    return Object.fromEntries(Object.entries(members).map(([address, role]) => {
      const email = address.trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw httpError(400, `'${address}' is not an e-mail address`);
      if (role === 'admin' || !API_KEY_ROLES.has(role)) throw httpError(400, `The role of ${email} must be viewer, operator, policy_manager or approver`);
      if (ADMIN_FIREBASE_EMAILS.has(email)) throw httpError(400, `${email} administers the platform and sees all workspaces already`);
      const other = workspaceOfMember(email);
      if (other && other !== tenant) throw httpError(409, `${email} belongs to the workspace '${other.tenant_id}' already`);
      return [email, role];
    }));
  }

  app.patch('/api/tenants/:tenantId', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
    const tenant = tenants.get(req.params.tenantId);
    if (!tenant) return res.status(404).json({ detail: 'Workspace not found' });
    if (tenant.admin) return res.status(400).json({ detail: 'The workspace of the platform administrator cannot be changed.' });
    const { tier = tenant.tier, status = tenant.status } = req.body ?? {};
    if (!TIER_ORDER.includes(tier)) return res.status(400).json({ detail: `tier must be one of: ${TIER_ORDER.join(', ')}` });
    if (!['active', 'suspended'].includes(status)) return res.status(400).json({ detail: 'status must be active or suspended' });
    const { members } = req.body ?? {};
    const people = members === undefined ? {} : { members: readMembers(members, tenant) };
    const removed = people.members ? Object.keys(tenant.members ?? {}).filter((email) => !Object.hasOwn(people.members, email)) : [];
    Object.assign(tenant, { tier, status, active: status === 'active', ...people });
    tenants.set(tenant.tenant_id, tenant);
    for (const email of removed) mfaStates.delete(mfaRecordId(tenant.tenant_id, email));
    if (dbActive && removed.length) trackDbWrite(deleteUsers(removed));
    await appendAudit({ event: 'tenant_updated', target: tenant.tenant_id, tier, status, ...people, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(tenant);
  });

  app.delete('/api/tenants/:tenantId', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
    const tenant = tenants.get(req.params.tenantId);
    if (!tenant) return res.status(404).json({ detail: 'Workspace not found' });
    if (tenant.admin) return res.status(400).json({ detail: 'The workspace of the platform administrator cannot be deleted.' });
    if (tenant.active) return res.status(409).json({ detail: 'Suspend the workspace first. Then its people have no access and its scans have stopped.' });
    await appendAudit({ event: 'tenant_deleted', target: tenant.tenant_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    deleteRecords(dbCollections.values(), tenant.tenant_id);
    mfaStates.delete(tenant.tenant_id);
    deletedTenants.set(tenant.tenant_id, { tenant_id: tenant.tenant_id });
    if (dbActive) trackDbWrite(deleteUsers([tenant.owner_email, ...Object.keys(tenant.members ?? {})].filter(Boolean)));
    await commitWorkspaceChanges();
    res.json({ tenant_id: tenant.tenant_id, deleted: true });
  });
}
