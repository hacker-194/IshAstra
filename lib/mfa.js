// Pure Node.js RFC 6238 TOTP MFA & hashed recovery-code utilities. Secrets are encrypted before they are stored.
import crypto from 'node:crypto';
import { safeEqual } from './audit_chain.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

export function buildOtpAuthUri({ secret, account = 'admin@ishastra', issuer = 'IshAstra' }) {
  const encIssuer = encodeURIComponent(issuer);
  const encAccount = encodeURIComponent(account);
  return `otpauth://totp/${encIssuer}:${encAccount}?secret=${encodeURIComponent(secret)}&issuer=${encIssuer}&algorithm=SHA1&digits=6&period=30`;
}

export function computeTotpCode(secretBase32, counter) {
  const key = base32Decode(secretBase32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

/** Returns the time step that the code belongs to, or 0 for a wrong code. */
export function verifyTotp(secretBase32, token, { window = 1, stepSeconds = 30, nowMs = Date.now() } = {}) {
  const normalized = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return 0;
  if (!/^[A-Z2-7]+$/.test(secretBase32 || '')) return 0; // anybody can compute the codes of an empty secret
  const counter = Math.floor(nowMs / 1000 / stepSeconds);
  for (let step = counter - window; step <= counter + window; step += 1) {
    if (safeEqual(computeTotpCode(secretBase32, step), normalized)) return step;
  }
  return 0;
}

const SEALED = 'sealed:';
const SECRET_FIELDS = ['secret', 'pending_secret'];
const sealingKey = (masterKey) => Buffer.from(crypto.hkdfSync('sha256', masterKey, '', 'ishastra-mfa-secret', 32));
const mapSecrets = (state, change) => ({
  ...state,
  ...Object.fromEntries(SECRET_FIELDS.filter((field) => state[field]).map((field) => [field, change(state[field])])),
});

export const hasUnsealedSecret = (state) => SECRET_FIELDS.some((field) => state[field] && !state[field].startsWith(SEALED));

/** The state as it is stored: its secrets encrypted, and bound to the workspace. Without a key (development) unchanged. */
export function sealMfaState(state, tenantId, masterKey) {
  if (!masterKey || !hasUnsealedSecret(state)) return state;
  return mapSecrets(state, (secret) => {
    if (secret.startsWith(SEALED)) return secret;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', sealingKey(masterKey), iv).setAAD(Buffer.from(tenantId));
    const text = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
    return SEALED + Buffer.concat([iv, cipher.getAuthTag(), text]).toString('base64url');
  });
}

/** The reverse. What cannot be opened stays sealed: no code matches it, and the right key can still open it later. */
export function openMfaState(state, tenantId, masterKey) {
  return mapSecrets(state, (secret) => {
    if (!masterKey || !secret.startsWith(SEALED)) return secret;
    try {
      const data = Buffer.from(secret.slice(SEALED.length), 'base64url');
      const decipher = crypto.createDecipheriv('aes-256-gcm', sealingKey(masterKey), data.subarray(0, 12), { authTagLength: 16 })
        .setAAD(Buffer.from(tenantId)).setAuthTag(data.subarray(12, 28));
      return decipher.update(data.subarray(28), undefined, 'utf8') + decipher.final('utf8');
    } catch {
      console.error(`[MFA] The second factor of workspace '${tenantId}' cannot be read with this ISHASTRA_AUDIT_HMAC_KEY. Its recovery codes still work.`);
      return secret;
    }
  });
}

export function generateRecoveryCodes(count = 8) {
  const plain = [];
  const hashed = [];
  for (let i = 0; i < count; i += 1) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    const formatted = `${raw.slice(0, 5)}-${raw.slice(5)}`;
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(formatted, salt, 32).toString('hex');
    plain.push(formatted);
    hashed.push({ salt, hash, used: false });
  }
  return { plain, hashed };
}

export function consumeRecoveryCode(codeInput, hashedList) {
  const clean = String(codeInput || '').trim().toUpperCase();
  if (!/^[0-9A-F]{5}-[0-9A-F]{5}$/.test(clean) || !Array.isArray(hashedList)) return false;
  for (const entry of hashedList) {
    if (entry.used) continue;
    const derived = crypto.scryptSync(clean, entry.salt, 32).toString('hex');
    if (safeEqual(derived, entry.hash)) {
      entry.used = true;
      return true;
    }
  }
  return false;
}

const MAX_WRONG_CODES = 5;
const LOCK_SECONDS = 300;

// Checks a TOTP or recovery code and records the outcome in `state`, which the caller must save.
// Wrong codes are counted per credential, so whoever holds a stolen key cannot lock out everyone else.
export function verifyMfaCode(state, code, actorId, now = Math.floor(Date.now() / 1000)) {
  const attempts = (state.wrong_codes ??= {});
  const lockedUntil = attempts[actorId]?.locked_until || 0;
  if (lockedUntil > now) return { ok: false, retryAfter: lockedUntil - now };

  const step = verifyTotp(state.secret, code, { nowMs: now * 1000 });
  if (step && step <= (state.last_code_step || 0)) return { ok: false, reused: true };
  const method = (step && 'totp') || (consumeRecoveryCode(code, state.recovery_codes_hashed) && 'recovery_code');
  if (method) {
    if (step) state.last_code_step = step;
    delete attempts[actorId];
    state.last_verified_at = now;
    return { ok: true, method };
  }
  const count = (attempts[actorId]?.count || 0) + 1;
  const retryAfter = count >= MAX_WRONG_CODES ? LOCK_SECONDS : 0;
  attempts[actorId] = retryAfter ? { locked_until: now + LOCK_SECONDS } : { count };
  return { ok: false, retryAfter };
}
