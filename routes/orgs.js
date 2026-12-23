import crypto from 'node:crypto';
import {
  ORG_ROLES,
  VALID_MEMBER_STATUSES,
  canAssignRole,
} from '../lib/permissions.js';

export function registerOrgRoutes(app, ctx) {
  const {
    requireAuth,
    isAdmin,
    organizations,
    teams,
    memberships,
    getOrgAccess,
    requireOrgRole,
    slugify,
    nowEpoch,
    appendAudit,
    commitWorkspaceChanges,
  } = ctx;

  app.get('/api/v2/orgs', requireAuth, (req, res) => {
    const memberOrgIds = new Set(
      Array.from(memberships.values())
        .filter((m) => m.user_id === req.tenant.tenant_id && m.status === 'active')
        .map((m) => m.org_id),
    );
    const all = Array.from(organizations.values())
      .filter((o) => isAdmin(req) || memberOrgIds.has(o.org_id))
      .sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 50));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    res.json({
      items: all.slice(offset, offset + limit),
      total: all.length,
      page: Math.floor(offset / limit) + 1,
      page_size: limit,
      has_next: offset + limit < all.length,
    });
  });

  app.post('/api/v2/orgs', requireAuth, async (req, res) => {
    const name = String(req.body?.name || '').trim();
    if (!name) return res.status(400).json({ detail: 'Organization name is required' });
    const orgId = `org_${crypto.randomBytes(6).toString('hex')}`;
    const slug = String(req.body?.slug || slugify(name)).trim().toLowerCase();
    const org = {
      org_id: orgId,
      tenant_id: req.tenant.tenant_id,
      name,
      slug,
      tier: 'free',
      settings: req.body?.settings && typeof req.body.settings === 'object' ? req.body.settings : {},
      created_at: nowEpoch(),
      updated_at: nowEpoch(),
    };
    organizations.set(orgId, org);
    const membershipId = `mem_${crypto.randomBytes(6).toString('hex')}`;
    memberships.set(membershipId, {
      membership_id: membershipId,
      org_id: orgId,
      user_id: req.tenant.tenant_id,
      role: 'org_admin',
      team_id: null,
      status: 'active',
      created_at: nowEpoch(),
    });
    await appendAudit({ event: 'org_created', target: orgId, org_id: orgId, name, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(org);
  });

  app.get('/api/v2/orgs/:orgId', requireAuth, (req, res) => {
    const access = getOrgAccess(req, req.params.orgId);
    if (!access.allowed) return res.status(access.status).json({ detail: access.detail });
    res.json(access.org);
  });

  app.patch('/api/v2/orgs/:orgId', requireAuth, async (req, res) => {
    const access = requireOrgRole(req, res, req.params.orgId, 'org_admin');
    if (!access) return;
    const org = access.org;
    if (typeof req.body?.name === 'string' && req.body.name.trim()) org.name = req.body.name.trim();
    if (typeof req.body?.slug === 'string' && req.body.slug.trim()) org.slug = req.body.slug.trim().toLowerCase();
    org.updated_at = nowEpoch();
    organizations.set(org.org_id, org);
    await appendAudit({ event: 'org_updated', target: org.org_id, org_id: org.org_id, actor_uid: req.user?.uid, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(org);
  });

  app.delete('/api/v2/orgs/:orgId', requireAuth, async (req, res) => {
    const { orgId } = req.params;
    const access = requireOrgRole(req, res, orgId, 'org_admin');
    if (!access) return;
    organizations.delete(orgId);
    for (const [tid, t] of teams.entries()) if (t.org_id === orgId) teams.delete(tid);
    for (const [mid, m] of memberships.entries()) if (m.org_id === orgId) memberships.delete(mid);
    await appendAudit({ event: 'org_deleted', target: orgId, org_id: orgId, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ org_id: orgId, status: 'deleted' });
  });

  app.get('/api/v2/orgs/:orgId/teams', requireAuth, (req, res) => {
    const access = getOrgAccess(req, req.params.orgId);
    if (!access.allowed) return res.status(access.status).json({ detail: access.detail });
    const items = Array.from(teams.values()).filter((t) => t.org_id === req.params.orgId);
    res.json({ items, total: items.length, page: 1, page_size: items.length || 50, has_next: false });
  });

  app.post('/api/v2/orgs/:orgId/teams', requireAuth, async (req, res) => {
    const { orgId } = req.params;
    if (!requireOrgRole(req, res, orgId, 'team_lead')) return;
    const name = String(req.body?.name || '').trim();
    if (!name) return res.status(400).json({ detail: 'Team name is required' });
    const teamId = `team_${crypto.randomBytes(6).toString('hex')}`;
    const team = {
      team_id: teamId,
      org_id: orgId,
      name,
      slug: String(req.body?.slug || slugify(name)).trim().toLowerCase(),
      role_mappings: req.body?.role_mappings || {},
      created_at: nowEpoch(),
    };
    teams.set(teamId, team);
    await appendAudit({ event: 'team_created', target: teamId, org_id: orgId, name, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(team);
  });

  app.delete('/api/v2/orgs/:orgId/teams/:teamId', requireAuth, async (req, res) => {
    if (!requireOrgRole(req, res, req.params.orgId, 'team_lead')) return;
    const team = teams.get(req.params.teamId);
    if (!team || team.org_id !== req.params.orgId) return res.status(404).json({ detail: 'Team not found' });
    teams.delete(req.params.teamId);
    for (const m of memberships.values()) {
      if (m.team_id === req.params.teamId) {
        m.team_id = null;
        memberships.set(m.membership_id, m);
      }
    }
    await appendAudit({ event: 'team_deleted', target: req.params.teamId, org_id: req.params.orgId, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ team_id: req.params.teamId, status: 'deleted' });
  });

  app.get('/api/v2/orgs/:orgId/members', requireAuth, (req, res) => {
    const access = getOrgAccess(req, req.params.orgId);
    if (!access.allowed) return res.status(access.status).json({ detail: access.detail });
    const teamId = req.query.team_id ? String(req.query.team_id) : null;
    const items = Array.from(memberships.values()).filter((m) => m.org_id === req.params.orgId && (!teamId || m.team_id === teamId));
    res.json({ items, total: items.length, page: 1, page_size: items.length || 50, has_next: false });
  });

  app.post('/api/v2/orgs/:orgId/members', requireAuth, async (req, res) => {
    const { orgId } = req.params;
    const access = requireOrgRole(req, res, orgId, 'team_lead');
    if (!access) return;
    const userId = String(req.body?.user_id || '').trim();
    const role = String(req.body?.role || 'org_member').trim();
    const status = String(req.body?.status || 'active').trim();
    if (!userId) return res.status(400).json({ detail: 'user_id is required' });
    if (!ORG_ROLES.has(role)) return res.status(400).json({ detail: `Invalid role: ${role}` });
    if (!VALID_MEMBER_STATUSES.has(status)) return res.status(400).json({ detail: `Invalid status: ${status}` });
    const assign = canAssignRole(access.role, role);
    if (!assign.allowed) return res.status(403).json({ detail: assign.reason });
    const membershipId = `mem_${crypto.randomBytes(6).toString('hex')}`;
    const membership = {
      membership_id: membershipId,
      org_id: orgId,
      user_id: userId,
      role,
      team_id: req.body?.team_id || null,
      status,
      created_at: nowEpoch(),
    };
    memberships.set(membershipId, membership);
    await appendAudit({ event: 'member_added', target: userId, org_id: orgId, role, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(membership);
  });

  app.patch('/api/v2/orgs/:orgId/members/:membershipId', requireAuth, async (req, res) => {
    const access = requireOrgRole(req, res, req.params.orgId, 'team_lead');
    if (!access) return;
    const actorRole = access.role;
    const m = memberships.get(req.params.membershipId);
    if (!m || m.org_id !== req.params.orgId) return res.status(404).json({ detail: 'Membership not found' });
    if (req.body?.role !== undefined) {
      const check = canAssignRole(actorRole, req.body.role);
      if (!check.allowed) {
        const status = ORG_ROLES.has(req.body.role) ? 403 : 400;
        return res.status(status).json({ detail: check.reason });
      }
      m.role = req.body.role;
    }
    if (req.body?.status !== undefined) {
      if (!VALID_MEMBER_STATUSES.has(req.body.status)) return res.status(400).json({ detail: 'Invalid status' });
      m.status = req.body.status;
    }
    memberships.set(m.membership_id, m);
    await appendAudit({ event: 'member_updated', target: m.membership_id, org_id: m.org_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(m);
  });

  app.delete('/api/v2/orgs/:orgId/members/:membershipId', requireAuth, async (req, res) => {
    if (!requireOrgRole(req, res, req.params.orgId, 'team_lead')) return;
    const m = memberships.get(req.params.membershipId);
    if (!m || m.org_id !== req.params.orgId) return res.status(404).json({ detail: 'Membership not found' });
    memberships.delete(req.params.membershipId);
    await appendAudit({ event: 'member_deleted', target: req.params.membershipId, org_id: req.params.orgId, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ membership_id: req.params.membershipId, status: 'deleted' });
  });
}
