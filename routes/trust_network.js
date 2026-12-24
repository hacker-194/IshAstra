import {
  VENDOR_CATEGORIES,
  issuePassport,
  issueTestingPermit,
  passportTier,
  toPublicPassportView,
  verifyPassportToken,
  verifyPermitToken,
} from '../lib/trust_network.js';
import { isHostAllowedInScope, isLoopbackAllowed, readHostPatterns, readTarget } from '../lib/scope_gate.js';
import { isUsableAssessment } from '../lib/compliance.js';
import { normalizeDomainHost, runSafeHeaderProbe } from '../lib/ssrf_guard.js';
import { PERMISSIONS } from '../lib/permissions.js';

export function registerTrustNetworkRoutes(app, ctx) {
  const {
    requireAuth,
    requirePlanTier,
    requirePermission,
    visibleValues,
    getVisibleRecord,
    jobs,
    passports,
    permits,
    revokedPermits,
    getTenantScope,
    authorizeTarget,
    recordDenial,
    getMfaState,
    platformSettings,
    validResidencyRegions,
    appendAudit,
    commitWorkspaceChanges,
    isDbActive,
    trackDbWrite,
    saveRevokedPermit,
    nowEpoch,
  } = ctx;

  /** The controls that IshAstra can see itself. Nobody can tick them. */
  function observedSignals(tenantId, domain, lastProbe) {
    const since = nowEpoch() - 90 * 86400;
    const isAbout = (host) => host === domain || host.endsWith(`.${domain}`);
    return {
      scope_authorized: isHostAllowedInScope(domain, getTenantScope({ tenant: { tenant_id: tenantId } }).doc).allowed,
      recent_assessment: (lastProbe?.mode === 'live_checked' && lastProbe.checked_at >= since)
        || Array.from(jobs.values()).some((j) => j.tenant_id === tenantId && isUsableAssessment(j) && j.finished_at >= since && isAbout(new URL(j.target).hostname)),
    };
  }

  app.get('/api/passports', requireAuth, (req, res) => {
    const items = visibleValues(passports, req).map((p) => ({ ...p, tier: passportTier(p.score) })).sort((a, b) => b.issued_at - a.issued_at);
    const total = items.length;
    const verified = items.filter((p) => p.score >= 70).length;
    const actionRequired = items.filter((p) => p.score < 45).length;
    const avgScore = total ? Math.round(items.reduce((s, p) => s + p.score, 0) / total) : 0;
    res.json({
      items,
      summary: { total, verified, action_required: actionRequired, avg_score: avgScore },
      categories: VENDOR_CATEGORIES,
    });
  });

  app.post('/api/passports', requireAuth, async (req, res) => {
    const b = req.body || {};
    const orgName = String(b.org_name || '').trim();
    const domain = normalizeDomainHost(b.domain);
    if (!orgName || orgName.length < 2) {
      return res.status(400).json({ detail: 'Organization name is required' });
    }
    if (!domain) {
      return res.status(400).json({ detail: 'A valid domain name is required (e.g., portal.example.test)' });
    }
    const incomingSignals = b.signals && typeof b.signals === 'object' ? b.signals : {};
    const passport = issuePassport({
      orgName: orgName.slice(0, 140),
      domain,
      category: String(b.category || 'Cloud / SaaS Vendor').trim(),
      country: String(b.country || 'Nepal').trim().slice(0, 64),
      residencyRegion: validResidencyRegions.has(b.residency_region) ? b.residency_region : platformSettings.residency_region,
      frameworks: Array.isArray(b.frameworks) && b.frameworks.length ? b.frameworks : ['nta-2077', 'nrb-crg-2023'],
      signals: { ...incomingSignals, ...observedSignals(req.tenant.tenant_id, domain) },
      validDays: Number(b.valid_days) || 90,
      ownerNote: String(b.owner_note || '').slice(0, 500),
    });
    const stored = { ...passport, tenant_id: req.tenant.tenant_id };
    passports.set(passport.id, stored);
    await appendAudit({ event: 'passport_issued', target: passport.id, org: passport.org_name, score: passport.score, tier: passport.tier, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(stored);
  });

  app.post('/api/passports/verify', requireAuth, (req, res) => {
    const result = verifyPassportToken(req.body?.token);
    res.status(result.valid ? 200 : 400).json(result);
  });

  app.get('/api/passports/:id', requireAuth, (req, res) => {
    const p = getVisibleRecord(passports, req, req.params.id);
    if (!p) return res.status(404).json({ detail: 'Trust Passport not found' });
    res.json(p);
  });

  app.post('/api/passports/:id/refresh', requireAuth, async (req, res) => {
    const existing = getVisibleRecord(passports, req, req.params.id);
    if (!existing) return res.status(404).json({ detail: 'Trust Passport not found' });
    const incoming = req.body?.signals && typeof req.body.signals === 'object' ? req.body.signals : {};
    const nextSignals = {
      ...existing.signals,
      ...Object.fromEntries(Object.entries(incoming).filter(([k]) => k in existing.signals).map(([k, v]) => [k, Boolean(v)])),
    };
    if (req.body?.sync_workspace_mfa) nextSignals.mfa_enabled = Boolean(getMfaState(req.tenant.tenant_id).enabled);
    const updated = issuePassport({
      id: existing.id,
      orgName: existing.org_name,
      domain: existing.domain,
      category: existing.category,
      country: existing.country,
      residencyRegion: existing.residency_region,
      frameworks: existing.frameworks,
      signals: { ...nextSignals, ...observedSignals(existing.tenant_id, existing.domain, existing.last_probe) },
      lastProbe: existing.last_probe,
      validDays: 90,
      ownerNote: existing.owner_note,
    });
    const stored = { ...updated, tenant_id: existing.tenant_id || req.tenant.tenant_id };
    passports.set(updated.id, stored);
    await appendAudit({ event: 'passport_refreshed', target: updated.id, score: updated.score, tier: updated.tier, tenant_id: stored.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json(stored);
  });

  app.post('/api/passports/:id/probe', requireAuth, async (req, res) => {
    const existing = getVisibleRecord(passports, req, req.params.id);
    if (!existing) return res.status(404).json({ detail: 'Trust Passport not found' });
    const rawProbeTarget = readTarget(req.body?.target || existing.domain);
    const normalizedProbeUrl = /^https?:\/\//i.test(rawProbeTarget) ? rawProbeTarget : `https://${rawProbeTarget}/`;
    const gate = authorizeTarget(req.tenant.tenant_id, normalizedProbeUrl);
    if (!gate.allowed) {
      await recordDenial(req.tenant.tenant_id, normalizedProbeUrl, gate, { passport_id: existing.id });
      await commitWorkspaceChanges();
      return res.status(403).json({
        ok: false,
        blocked: true,
        mode: 'scope_gate_denied',
        reason: gate.reason,
        detail: gate.reason,
        code: gate.code,
      });
    }
    if (gate.host !== existing.domain && !gate.host.endsWith(`.${existing.domain}`)) {
      return res.status(400).json({ detail: `This passport is about ${existing.domain}; probe that host or one of its subdomains` });
    }
    const probeResult = await runSafeHeaderProbe(normalizedProbeUrl, {
      allowLoopback: isLoopbackAllowed(gate.host),
      scopeDoc: gate.scopeDoc,
      followRedirects: true,
    });
    if (probeResult.blocked) {
      await appendAudit({ event: 'passport_probe_blocked', target: existing.id, reason: probeResult.reason, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
      await commitWorkspaceChanges();
      return res.status(403).json(probeResult);
    }
    let passport = existing;
    if (probeResult.mode === 'live_checked') { // anything else says nothing about the vendor
      passport = {
        ...issuePassport({
          id: existing.id,
          orgName: existing.org_name,
          domain: existing.domain,
          category: existing.category,
          country: existing.country,
          residencyRegion: existing.residency_region,
          frameworks: existing.frameworks,
          signals: { ...existing.signals, ...observedSignals(existing.tenant_id, existing.domain, probeResult) },
          lastProbe: probeResult,
          expiresAt: existing.expires_at,
          ownerNote: existing.owner_note,
        }),
        tenant_id: existing.tenant_id,
      };
      passports.set(passport.id, passport);
    }
    await appendAudit({ event: 'passport_probed', target: existing.id, mode: probeResult.mode, headers_score: probeResult.headers_score, tenant_id: existing.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ probe: probeResult, passport });
  });

  app.delete('/api/passports/:id', requireAuth, async (req, res) => {
    const existing = getVisibleRecord(passports, req, req.params.id);
    if (!existing) return res.status(404).json({ detail: 'Trust Passport not found' });
    passports.delete(existing.id);
    await appendAudit({ event: 'passport_removed', target: req.params.id, tenant_id: existing.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ id: req.params.id, deleted: true });
  });

  // Intentionally unauthenticated read-only shareable badge endpoint (strictly non-sensitive fields)
  app.get('/api/public/passport/:id', (req, res) => {
    const p = passports.get(req.params.id);
    if (!p) return res.status(404).json({ detail: 'Public Trust Passport not found' });
    res.setHeader('Cache-Control', 'no-store');
    res.json(toPublicPassportView(p));
  });

  app.get('/api/permits', requireAuth, requirePlanTier('standard'), (req, res) => {
    const items = visibleValues(permits, req)
      .sort((a, b) => b.valid_from - a.valid_from)
      .map((p) => ({
        ...p,
        status: revokedPermits.has(p.id) ? 'revoked' : (p.valid_until < nowEpoch() ? 'expired' : 'active'),
      }));
    res.json({ items, total: items.length });
  });

  app.post('/api/permits', requireAuth, requirePlanTier('standard'), requirePermission(PERMISSIONS.PERMIT_WRITE), async (req, res) => {
    const b = req.body || {};
    const testerName = String(b.tester_name || '').trim();
    const emergencyContact = String(b.emergency_contact || '').trim();
    const hosts = readHostPatterns(Array.isArray(b.hosts) ? b.hosts : String(b.hosts || '').split(/[\n,]+/), 'hosts');
    if (!testerName) return res.status(400).json({ detail: 'Authorized tester name is required' });
    if (!hosts.length) return res.status(400).json({ detail: 'At least one authorized host/domain is required' });
    if (hosts.length > 50) return res.status(400).json({ detail: 'One permit can name at most 50 hosts' });
    if (!emergencyContact) return res.status(400).json({ detail: 'Emergency stop contact is required' });
    const scopeDoc = getTenantScope(req).doc;
    const refused = hosts.map((host) => isHostAllowedInScope(host, scopeDoc)).find((check) => !check.allowed);
    if (refused) {
      return res.status(403).json({ detail: `A permit can only name hosts that the workspace scope authorizes. ${refused.reason}` });
    }
    const permit = issueTestingPermit({
      program: String(b.program || scopeDoc.program || 'Authorized Security Assessment').slice(0, 140),
      issuedBy: String(b.issued_by || platformSettings.org_name || 'CISO Office').slice(0, 120),
      testerName: testerName.slice(0, 120),
      testerOrg: String(b.tester_org || 'Independent Researcher').slice(0, 120),
      hosts,
      validHours: Number(b.valid_hours) || 72,
      notAfter: scopeDoc.expires_at ? Math.floor(Date.parse(scopeDoc.expires_at) / 1000) : undefined,
      rulesOfEngagement: String(b.rules_of_engagement || 'Non-destructive testing only. No DoS, no data exfiltration, stop immediately upon accessing sensitive PII.').slice(0, 600),
      emergencyContact: emergencyContact.slice(0, 160),
    });
    const stored = { ...permit, tenant_id: req.tenant.tenant_id };
    permits.set(permit.id, stored);
    await appendAudit({ event: 'permit_issued', target: permit.id, tester: permit.tester_name, hosts: permit.hosts.join(','), tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.status(201).json(stored);
  });

  app.post('/api/permits/verify', requireAuth, requirePlanTier('standard'), (req, res) => {
    const result = verifyPermitToken(req.body?.token, revokedPermits);
    res.status(result.valid ? 200 : 400).json(result);
  });

  app.post('/api/permits/:id/revoke', requireAuth, requirePlanTier('standard'), requirePermission(PERMISSIONS.PERMIT_WRITE), async (req, res) => {
    const p = getVisibleRecord(permits, req, req.params.id);
    if (!p) return res.status(404).json({ detail: 'Permit not found' });
    revokedPermits.add(p.id);
    p.status = 'revoked';
    p.revoked_at = nowEpoch();
    permits.set(p.id, p);
    if (isDbActive()) {
      trackDbWrite(saveRevokedPermit(p.id, req.user?.uid));
    }
    await appendAudit({ event: 'permit_revoked_killswitch', target: p.id, tester: p.tester_name, tenant_id: p.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ id: p.id, status: 'revoked', revoked_at: p.revoked_at });
  });
}
