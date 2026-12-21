// Pure Node.js RFC 6238 TOTP MFA & hashed recovery-code utilities.
import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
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

export function base32Decode(str) {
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

function safeEqualString(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function verifyTotp(secretBase32, token, { window = 1, stepSeconds = 30, nowMs = Date.now() } = {}) {
  const normalized = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return false;
  const counter = Math.floor(nowMs / 1000 / stepSeconds);
  for (let delta = -window; delta <= window; delta += 1) {
    const candidate = computeTotpCode(secretBase32, counter + delta);
    if (safeEqualString(candidate, normalized)) return true;
  }
  return false;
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
  if (!clean || !Array.isArray(hashedList)) return false;
  for (const entry of hashedList) {
    if (entry.used) continue;
    const derived = crypto.scryptSync(clean, entry.salt, 32).toString('hex');
    if (safeEqualString(derived, entry.hash)) {
      entry.used = true;
      return true;
    }
  }
  return false;
}
