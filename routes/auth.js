import crypto from 'node:crypto';
import {
  buildOtpAuthUri,
  emptyMfaState,
  generateRecoveryCodes,
  generateTotpSecret,
  mfaRecordId,
  verifyTotp,
} from '../lib/mfa.js';
import {
  API_KEY_ROLES,
  PERMISSIONS,
  canAssignKeyRole,
  getPermissionsForRole,
  hasPermission,
} from '../lib/permissions.js';

const KEY_SETUP_DAYS = 7;

export function registerAuthRoutes(app, ctx) {
  const {
    publicFirebaseConfig,
    isDbActive,
    configuredApiKey,
    requireAdmin,
    requireAuth,
    requirePermission,
    requireMfaIfEnforced,
    isMfaRequired,
    passesMfaCheck,
    getMfaState,
    saveMfaState,
    workspaceUsesMfa,
    mfaStates,
    appendAudit,
    commitWorkspaceChanges,
    nowEpoch,
    visibleValues,
    getVisibleRecord,
    apiKeys,
    tenants,
    normalizeKeyRole,
    isAdmin,
    sha256Hex,
  } = ctx;

  app.get('/api/auth/client-config', (_req, res) => {
    res.json({
      firebase: publicFirebaseConfig,
      auth_required: Boolean(isDbActive() || configuredApiKey),
      cloud_persistence: isDbActive(),
    });
  });

  app.get('/api/auth/mfa/status', requireAuth, (req, res) => {
    const state = getMfaState(req);
    res.json({
      enabled: state.enabled,
      required: hasPermission(req.actorRole, PERMISSIONS.API_KEY_MANAGE) && (isMfaRequired() || workspaceUsesMfa(req.tenant.tenant_id)),
      setup_refused: setupRefusal(req),
      enrolled_at: state.enrolled_at,
      last_verified_at: state.last_verified_at,
      recovery_codes_remaining: state.recovery_codes_hashed.filter((c) => !c.used).length,
      pending_setup: Boolean(state.pending_secret),
    });
  });

  // Whoever finds a key must not be able to choose the second factor that protects it.
  function setupRefusal(req) {
    if (!req.user && req.person !== req.actorId) return `This API key needs the codes of ${req.person}, who made it. They set up their second factor themselves.`;
    const isOldKey = nowEpoch() - req.keyMadeAt > KEY_SETUP_DAYS * 86_400;
    if (isOldKey && !getMfaState(req).last_verified_at) return `An API key can set up a second factor only in its first ${KEY_SETUP_DAYS} days. Ask an administrator for a new key.`;
    return null;
  }

  async function checkMayEnrol(req, res, next) {
    const refusal = setupRefusal(req);
    if (refusal) {
      await appendAudit({ event: 'mfa_setup_refused', target: req.person, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
      return res.status(403).json({ detail: refusal });
    }
    if (!getMfaState(req).enabled) return next();
    return res.status(409).json({ detail: 'MFA is already enabled. Disable it with a valid code before enrolling again.' });
  }

  app.post('/api/auth/mfa/setup', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), checkMayEnrol, async (req, res) => {
    const secret = generateTotpSecret();
    saveMfaState({ ...getMfaState(req), pending_secret: secret });
    const otpauth_uri = buildOtpAuthUri({ secret, account: req.actorName, issuer: 'IshAstra' });
    await appendAudit({ event: 'mfa_setup_initiated', target: req.person, tenant_id: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({
      secret,
      otpauth_uri,
      digits: 6,
      period: 30,
      algorithm: 'SHA1',
      note: 'Add this secret to Google Authenticator, Authy, or 1Password, then confirm with a 6-digit code.',
    });
  });

  app.post('/api/auth/mfa/enable', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), checkMayEnrol, async (req, res) => {
    const state = getMfaState(req);
    const code = String(req.body?.code || '').trim();
    if (!state.pending_secret) {
      return res.status(400).json({ detail: 'No pending MFA setup found. Call setup first.' });
    }
    const step = verifyTotp(state.pending_secret, code);
    if (!step) {
      return res.status(400).json({ detail: 'Invalid 6-digit TOTP code' });
    }
    const recovery = generateRecoveryCodes(8);
    state.secret = state.pending_secret;
    state.pending_secret = null;
    state.enabled = true;
    state.enrolled_at = nowEpoch();
    state.last_verified_at = nowEpoch();
    state.last_code_step = step;
    state.recovery_codes_hashed = recovery.hashed;
    saveMfaState(state);
    mfaStates.set(req.tenant.tenant_id, { ...emptyMfaState(), tenant_id: req.tenant.tenant_id, enabled: true });
    await appendAudit({ event: 'mfa_enabled', target: req.person, tenant_id: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({
      enabled: true,
      recovery_codes: recovery.plain,
      note: 'Store recovery codes securely offline. They are shown only once.',
    });
  });

  app.post('/api/auth/mfa/disable', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), async (req, res) => {
    const { tenant_id: tenantId } = req.tenant;
    const wasEnabled = getMfaState(req).enabled;
    if (wasEnabled && !await passesMfaCheck(req, res)) return;
    const { last_verified_at } = getMfaState(req);
    saveMfaState({ ...emptyMfaState(), tenant_id: tenantId, person: req.person, last_verified_at });
    const isUsedByOthers = Array.from(mfaStates.values()).some((s) => s.tenant_id === tenantId && s.person && s.enabled);
    if (wasEnabled && !isUsedByOthers) mfaStates.delete(tenantId);
    await appendAudit({ event: 'mfa_disabled', target: req.person, tenant_id: tenantId });
    await commitWorkspaceChanges();
    res.json({ enabled: false });
  });

  app.get('/api/auth/mfa/people', requireAuth, requireAdmin, (_req, res) => {
    const enrolled = Array.from(mfaStates.values()).filter((state) => state.person && state.enabled);
    res.json({ people: enrolled.map(({ tenant_id, person, enrolled_at, last_verified_at }) => ({
      tenant_id, person, key_name: apiKeys.get(person)?.name, enrolled_at, last_verified_at,
    })) });
  });

  app.post('/api/auth/mfa/reset', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
    const id = mfaRecordId(req.body?.tenant_id, req.body?.person);
    const state = mfaStates.get(id);
    if (!state) return res.status(404).json({ detail: 'This person has no second factor' });
    mfaStates.delete(id);
    await appendAudit({ event: 'mfa_reset', target: state.person, tenant_id: state.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ tenant_id: state.tenant_id, person: state.person, reset: true });
  });

  app.get('/api/auth/api-keys', requireAuth, (req, res) => {
    const keys = visibleValues(apiKeys, req).map(({ secret: _s, secret_hash: _h, ...rest }) => {
      const role = normalizeKeyRole(rest.role, 'operator');
      return { ...rest, role, permissions: getPermissionsForRole(role) };
    });
    const roles = hasPermission(req.actorRole, PERMISSIONS.API_KEY_MANAGE) ? [...API_KEY_ROLES] : [];
    res.json({ keys, available_roles: roles.filter((role) => canAssignKeyRole(req.actorRole, role).allowed) });
  });

  app.post('/api/auth/api-keys', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), requireMfaIfEnforced, async (req, res) => {
    const name = String(req.body?.name || '').trim();
    if (!name || name.length > 100) return res.status(400).json({ detail: 'API key name is required, with at most 100 characters' });
    const requestedRole = req.body?.role ? String(req.body.role).trim().toLowerCase() : 'operator';
    const roleCheck = canAssignKeyRole(req.actorRole, requestedRole);
    if (!roleCheck.allowed) {
      return res.status(roleCheck.status || 403).json({ detail: roleCheck.reason });
    }
    const id = `key_${crypto.randomBytes(6).toString('hex')}`;
    const raw = `ishastra_${crypto.randomBytes(24).toString('hex')}`;
    const targetTenantId = req.body?.tenant_id ? String(req.body.tenant_id) : req.tenant.tenant_id;
    if (targetTenantId !== req.tenant.tenant_id && !isAdmin(req)) {
      return res.status(403).json({ detail: 'Only an administrator can issue keys for another workspace' });
    }
    if (!tenants.has(targetTenantId)) {
      return res.status(404).json({ detail: `Unknown workspace '${targetTenantId}'` });
    }
    const permissions = getPermissionsForRole(requestedRole);
    const record = {
      id,
      name,
      prefix: raw.slice(0, 16),
      tenant_id: targetTenantId,
      role: requestedRole,
      permissions,
      active: true,
      // Keys from a platform administrator are handed to other people, so those keys stand for themselves.
      ...(isAdmin(req) ? {} : { created_by: req.person }),
      created_at: nowEpoch(),
      last_used: null,
      secret_hash: sha256Hex(raw),
    };
    apiKeys.set(id, record);
    await appendAudit({
      event: 'api_key_created',
      target: id,
      name,
      role: requestedRole,
      tenant_id: targetTenantId,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.status(201).json({ ...record, secret_hash: undefined, key: raw, api_key: raw });
  });

  app.delete('/api/auth/api-keys/:keyId', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), requireMfaIfEnforced, async (req, res) => {
    const record = getVisibleRecord(apiKeys, req, req.params.keyId);
    if (!record) return res.status(404).json({ detail: 'API key not found' });
    if (!canAssignKeyRole(req.actorRole, normalizeKeyRole(record.role)).allowed) {
      return res.status(403).json({ detail: `Role '${req.actorRole}' cannot revoke a key with role '${record.role}'` });
    }
    record.active = false;
    apiKeys.set(record.id, record);
    mfaStates.delete(mfaRecordId(record.tenant_id, record.id));
    await appendAudit({ event: 'api_key_revoked', target: req.params.keyId, tenant_id: record.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ id: req.params.keyId, revoked: true });
  });
}
