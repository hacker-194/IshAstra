import crypto from 'node:crypto';
import {
  buildOtpAuthUri,
  generateRecoveryCodes,
  generateTotpSecret,
  verifyTotp,
} from '../lib/mfa.js';
import {
  API_KEY_ROLES,
  PERMISSIONS,
  canAssignKeyRole,
  getPermissionsForRole,
  hasPermission,
} from '../lib/permissions.js';

export function registerAuthRoutes(app, ctx) {
  const {
    publicFirebaseConfig,
    isDbActive,
    configuredApiKey,
    requireAuth,
    requirePermission,
    requireMfaIfEnforced,
    isMfaRequired,
    passesMfaCheck,
    getMfaState,
    mfaStates,
    platformSettings,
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
    const state = getMfaState(req.tenant.tenant_id);
    res.json({
      enabled: state.enabled,
      required: isMfaRequired(),
      enrolled_at: state.enrolled_at,
      last_verified_at: state.last_verified_at,
      recovery_codes_remaining: state.recovery_codes_hashed.filter((c) => !c.used).length,
      pending_setup: Boolean(state.pending_secret),
    });
  });

  function checkMayEnrol(req, res, next) {
    if (req.tenant.admin && !isAdmin(req)) {
      return res.status(403).json({ detail: 'Only an administrator can set up the second factor of the administrator workspace.' });
    }
    if (!getMfaState(req.tenant.tenant_id).enabled) return next();
    return res.status(409).json({ detail: 'MFA is already enabled. Disable it with a valid code before enrolling again.' });
  }

  app.post('/api/auth/mfa/setup', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), checkMayEnrol, async (req, res) => {
    const state = getMfaState(req.tenant.tenant_id);
    const secret = generateTotpSecret();
    state.pending_secret = secret;
    mfaStates.set(req.tenant.tenant_id, state);
    const account = `${req.tenant.tenant_id}@ishastra`;
    const otpauth_uri = buildOtpAuthUri({ secret, account, issuer: 'IshAstra' });
    await appendAudit({ event: 'mfa_setup_initiated', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id });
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
    const state = getMfaState(req.tenant.tenant_id);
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
    mfaStates.set(req.tenant.tenant_id, state);
    await appendAudit({ event: 'mfa_enabled', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({
      enabled: true,
      recovery_codes: recovery.plain,
      note: 'Store recovery codes securely offline. They are shown only once.',
    });
  });

  app.post('/api/auth/mfa/disable', requireAuth, requirePermission(PERMISSIONS.API_KEY_MANAGE), async (req, res) => {
    const state = getMfaState(req.tenant.tenant_id);
    const endsRequirement = state.enabled && isAdmin(req);
    if (state.enabled && !await passesMfaCheck(req, res)) return;
    state.enabled = false;
    state.secret = null;
    state.pending_secret = null;
    state.recovery_codes_hashed = [];
    state.wrong_codes = {};
    state.enrolled_at = null;
    mfaStates.set(req.tenant.tenant_id, state);
    if (endsRequirement) platformSettings.mfa_required = false;
    await appendAudit({ event: 'mfa_disabled', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ enabled: false });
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
    await appendAudit({ event: 'api_key_revoked', target: req.params.keyId, tenant_id: record.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    res.json({ id: req.params.keyId, revoked: true });
  });
}
