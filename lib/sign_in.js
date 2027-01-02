import { safeEqual } from './audit_chain.js';
import { isEmailAllowedByPolicy } from './auth_guard.js';
import { PERMISSIONS, getPermissionsForRole, hasPermission, normalizeKeyRole } from './permissions.js';

// Firebase gives no new token to an account that was disabled there, so an old token does not count.
const MAX_TOKEN_AGE_S = 600;
// It does not notice when only the Google account is suspended, but nobody can sign in again with such an account.
const MAX_SIGN_IN_AGE_S = 12 * 3600;

export const isActiveTenant = (tenant) => Boolean(tenant?.active) && tenant.status === 'active';

// Decides who a request comes from and which workspace it may enter. `env` holds the sign-in allowlist.
export function createSignIn({
  adminAuth,
  ADMIN_FIREBASE_EMAILS,
  apiKeys,
  CONFIGURED_API_KEY,
  DEFAULT_TENANT_ID,
  dbActive,
  deletedTenants,
  env = process.env,
  nowEpoch,
  platformSettings,
  recordKeyUse,
  sha256Hex,
  tenants,
  trackDbWrite,
  upsertUser,
}) {
  function accessRefusal(tenant, email = tenant?.owner_email) {
    if (email && !ADMIN_FIREBASE_EMAILS.has(email) && !isEmailAllowedByPolicy(email, env).allowed) {
      return `${email} has no access to this server. Ask its administrator for access.`;
    }
    return !tenant || isActiveTenant(tenant) ? null : 'This workspace is suspended. Ask the platform administrator.';
  }

  // A key that a person made works only as long as that person may manage the keys of the workspace.
  function isMakerStillTrusted({ created_by: maker }, tenant) {
    if (!maker?.includes('@') || maker === tenant.owner_email) return true;
    return Object.hasOwn(tenant.members ?? {}, maker) && hasPermission(tenant.members[maker], PERMISSIONS.API_KEY_MANAGE);
  }

  const workspaceOfMember = (email) => [...tenants.values()].find((tenant) => Object.hasOwn(tenant.members ?? {}, email));

  function isFromThisComputer(req) {
    const host = req.get('host') || '';
    const origin = req.get('origin');
    return /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(host) && (!origin || [`http://${host}`, `https://${host}`].includes(origin));
  }

  async function resolveTenant(req) {
    const authHeader = req.get('authorization') || '';
    if (authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (!token) return null;
      if (CONFIGURED_API_KEY && safeEqual(token, CONFIGURED_API_KEY)) {
        return {
          tenant: tenants.get(DEFAULT_TENANT_ID),
          method: 'api_key',
          role: 'admin',
          permissions: getPermissionsForRole('admin'),
          apiKeyId: 'master-key',
          user: null,
        };
      }
      const tokenHash = sha256Hex(token);
      for (const rec of apiKeys.values()) {
        const hashMatch = Boolean(rec.secret_hash) && safeEqual(rec.secret_hash, tokenHash);
        const legacyMatch = !rec.secret_hash && Boolean(rec.secret) && safeEqual(rec.secret, token);
        if (!rec.active || (!hashMatch && !legacyMatch)) continue;
        const tenant = tenants.get(rec.tenant_id);
        if (!tenant) return null;
        const refused = accessRefusal(tenant)
          ?? (isMakerStillTrusted(rec, tenant) ? null : 'The person who made this API key may no longer manage keys here. Ask for a new key.');
        if (refused) return { refused, who: rec.id };
        if (legacyMatch) {
          rec.secret_hash = tokenHash;
          delete rec.secret;
        }
        const keyRole = normalizeKeyRole(rec.role, 'operator');
        if (legacyMatch || nowEpoch() - (rec.last_used || 0) >= 60) {
          rec.last_used = nowEpoch();
          // Only this field: the whole record could undo a revocation that another server process has just written.
          if (legacyMatch) apiKeys.set(rec.id, rec);
          else if (dbActive) trackDbWrite(recordKeyUse(rec.id, rec.last_used));
        }
        return {
          tenant,
          method: 'api_key',
          role: keyRole,
          permissions: getPermissionsForRole(keyRole),
          apiKeyId: rec.id,
          apiKeyName: rec.name,
          person: rec.created_by,
          keyMadeAt: rec.created_at,
          user: null,
        };
      }
      let decoded;
      try {
        decoded = await adminAuth.verifyIdToken(token);
      } catch (err) {
        if (/fetching public keys/i.test(err?.message)) throw err;
        return null;
      }
      const isWithin = (time, limit) => nowEpoch() - time <= limit;
      if (!isWithin(decoded.auth_time, MAX_SIGN_IN_AGE_S)) {
        return { expired: 'You signed in with Google more than 12 hours ago. Reload the page and sign in again.' };
      }
      if (!isWithin(decoded.iat, MAX_TOKEN_AGE_S)) {
        return { expired: 'Your Google sign-in was not renewed for ten minutes. Reload the page. If that does not help, the clock of the server is wrong.' };
      }
      if (decoded.firebase?.sign_in_provider !== 'google.com') return { refused: 'Only Google accounts can sign in.', who: decoded.uid };
      const email = decoded.email_verified === true ? String(decoded.email || '').trim().toLowerCase() : '';
      if (!email) return { refused: 'Your account has no verified e-mail address.', who: decoded.uid };
      const team = ADMIN_FIREBASE_EMAILS.has(email) ? undefined : workspaceOfMember(email);
      const tid = ADMIN_FIREBASE_EMAILS.has(email) ? DEFAULT_TENANT_ID : team?.tenant_id ?? `user_${sha256Hex(email).slice(0, 12)}`;
      let tenant = tenants.get(tid);
      const refused = team ? accessRefusal(team, null) : accessRefusal(tenant, email);
      if (refused) return { refused, who: email };
      if (!team && tenant?.owner_email && tenant.owner_email !== email) return { refused: 'This workspace belongs to another account. Ask the platform administrator for access.', who: email };
      if (deletedTenants.has(tid)) return { refused: 'Your workspace was deleted. Ask the platform administrator for access.', who: email };
      if (!tenant) {
        tenant = {
          tenant_id: tid,
          name: decoded.name || email,
          email,
          owner_email: email,
          tier: 'free',
          status: 'active',
          active: true,
          admin: false,
          scope: 'write',
          residency_region: platformSettings.residency_region,
          created_at: nowEpoch(),
        };
        tenants.set(tid, tenant);
      }
      if (dbActive) {
        await upsertUser(decoded.uid, decoded.email || '', decoded.name || '');
      }
      const fbRole = tenant.admin ? 'admin' : team?.members[email] ?? 'approver';
      return {
        tenant,
        method: 'firebase',
        role: fbRole,
        permissions: getPermissionsForRole(fbRole),
        person: email,
        user: {
          uid: decoded.uid,
          email: decoded.email || '',
          name: decoded.name || decoded.email || 'User',
          picture: decoded.picture || '',
        },
      };
    }
    if (CONFIGURED_API_KEY || dbActive) return null;
    if (!isFromThisComputer(req)) {
      return { refused: 'Without an API key this server answers only its own page on localhost. Set ISHASTRA_API_KEY to use it under another address.', who: 'another website' };
    }
    return {
      tenant: tenants.get(DEFAULT_TENANT_ID),
      method: 'local',
      role: 'admin',
      permissions: getPermissionsForRole('admin'),
      user: null,
    };
  }

  return { resolveTenant, workspaceOfMember };
}
