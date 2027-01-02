import fs from 'node:fs';
import tls from 'node:tls';
import { parseCsvList } from './auth_guard.js';

export function envInt(name, def, min, max, env = process.env) {
  const n = Number.parseInt(String(env[name] ?? '').trim(), 10);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, n));
}

export function sqlSslOptions(env = process.env) {
  const isOff = (value, whenEmpty) => (value ? /^(0|false|off|no|disable)$/i.test(value.trim()) : whenEmpty);
  if (isOff(env.SQL_SSL, true)) return undefined;
  const rejectUnauthorized = !isOff(env.SQL_SSL_REJECT_UNAUTHORIZED, false);
  const file = (env.NODE_EXTRA_CA_CERTS || '').trim();
  if (!file) return { rejectUnauthorized };
  try {
    return { rejectUnauthorized, ca: [...tls.rootCertificates, fs.readFileSync(file, 'utf8')] };
  } catch (err) {
    throw new Error(`The certificate in NODE_EXTRA_CA_CERTS cannot be read: ${err.message}`, { cause: err });
  }
}

export function trustProxySetting(env = process.env) {
  const raw = String(env.ISHASTRA_TRUST_PROXY ?? '').trim();
  if (!raw) return 1;
  if (/^(off|false|direct|0)$/i.test(raw)) return false;
  const hops = Number(raw);
  return Number.isInteger(hops) && hops >= 1 && hops <= 10 ? hops : 1;
}

export const REQUIRED_SECRETS = [
  'ISHASTRA_API_KEY',
  'ISHASTRA_AUDIT_HMAC_KEY',
  'ISHASTRA_BUNDLE_SECRET',
  'ISHASTRA_PASSPORT_SECRET',
];

export const REQUIRED_SQL_VARS = ['SQL_HOST', 'SQL_DB_NAME', 'SQL_USER', 'SQL_PASSWORD'];

const PLACEHOLDER_RE = /(change[-_ ]?me|replace[-_ ]?(me|in[-_ ]?prod)|demo[-_ ]?(secret|key|api))/i;

export function validateProductionConfig(env = process.env) {
  const errors = [];
  const warnings = [];
  const isProduction = String(env.NODE_ENV || '').toLowerCase() === 'production';

  const secretOwners = new Map();
  for (const name of REQUIRED_SECRETS) {
    const value = String(env[name] || '').trim();
    if (!value) {
      (isProduction ? errors : warnings).push(`${name} is not set`);
    } else if (value.length < 16) {
      (isProduction ? errors : warnings).push(`${name} should be at least 16 characters`);
    } else if (PLACEHOLDER_RE.test(value)) {
      (isProduction ? errors : warnings).push(`${name} still uses a demo/placeholder value`);
    }
    if (value) {
      if (secretOwners.has(value)) {
        (isProduction ? errors : warnings).push(`${name} uses the same value as ${secretOwners.get(value)}; use a different random value for each secret`);
      } else {
        secretOwners.set(value, name);
      }
    }
  }

  for (const name of REQUIRED_SQL_VARS) {
    if (!String(env[name] || '').trim()) {
      (isProduction ? errors : warnings).push(`${name} is not set (in-memory storage is not safe for production)`);
    }
  }

  if (isProduction) {
    if (parseCsvList(env.ISHASTRA_ALLOWED_EMAILS).length === 0 && parseCsvList(env.ISHASTRA_ALLOWED_DOMAINS).length === 0) {
      errors.push('At least one sign-in allowlist is required in production (set ISHASTRA_ALLOWED_EMAILS or ISHASTRA_ALLOWED_DOMAINS)');
    }
    if (String(env.ISHASTRA_REQUIRE_MFA || '').trim() !== '1') {
      warnings.push('ISHASTRA_REQUIRE_MFA is not 1 in production; set it to 1 and enroll the second factor before go-live');
    }
    if (String(env.ISHASTRA_REQUIRE_APPROVAL || '').trim() !== '1') {
      warnings.push('ISHASTRA_REQUIRE_APPROVAL is not 1 in production; a scan does not need a recorded customer approval');
    }
    if (String(env.ISHASTRA_REQUIRE_APPROVAL || '').trim() === '1' && String(env.ISHASTRA_REQUIRE_INDEPENDENT_APPROVER || '').trim() !== '1') {
      warnings.push('ISHASTRA_REQUIRE_INDEPENDENT_APPROVER is not 1; the same key can request and approve a scan');
    }
    const trustProxyRaw = String(env.ISHASTRA_TRUST_PROXY ?? '').trim();
    if (trustProxyRaw) {
      if (!/^(?:[1-9]|10)$/.test(trustProxyRaw) && !/^(?:0|off|false|direct)$/i.test(trustProxyRaw)) {
        errors.push('ISHASTRA_TRUST_PROXY must be a hop count from 1 to 10, or 0/off when IshAstra is reached directly');
      } else if (/^(?:0|off|false|direct)$/i.test(trustProxyRaw)) {
        warnings.push('ISHASTRA_TRUST_PROXY is off in production; clients behind a reverse proxy share one rate-limit address');
      }
    }
    if (!String(env.ISHASTRA_HOST || '').trim()) {
      warnings.push('ISHASTRA_HOST is not set; the server answers on every network address without HTTPS, not only to your proxy');
    }
    if (!String(env.ISHASTRA_SCANNER_SOCKET || '').trim()) {
      warnings.push('ISHASTRA_SCANNER_SOCKET is not set; scans run inside the server, next to its secrets');
    }
    if (String(env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE || '').trim() === '1') {
      warnings.push('ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1 is enabled in production; disable it unless testing local loopback targets');
    }
    if (String(env.ISHASTRA_RATE_LIMIT_DISABLED || '').trim() === '1') {
      warnings.push('ISHASTRA_RATE_LIMIT_DISABLED=1 is ignored in production; API rate limiting stays on');
    }
    const publicUrl = String(env.ISHASTRA_PUBLIC_URL || '').trim();
    if (!publicUrl) {
      warnings.push('ISHASTRA_PUBLIC_URL is not set; auditor links are built from the Host header of the request');
    } else if (!/^https:\/\/[^/?#\s]+\/?$/i.test(publicUrl) || !URL.canParse(publicUrl)) {
      errors.push('ISHASTRA_PUBLIC_URL must be an https:// address with no path, for example https://security.example.com');
    }
    if (String(env.FIREBASE_AUTH_EMULATOR_HOST || '').trim()) {
      errors.push('FIREBASE_AUTH_EMULATOR_HOST accepts sign-in tokens that anybody can forge; remove it');
    }
    const metricsToken = String(env.ISHASTRA_METRICS_TOKEN || '').trim();
    if (metricsToken && (metricsToken.length < 16 || PLACEHOLDER_RE.test(metricsToken))) {
      errors.push('ISHASTRA_METRICS_TOKEN must be a random value of at least 16 characters, or empty to switch /metrics off');
    } else if (metricsToken && secretOwners.has(metricsToken)) {
      errors.push(`ISHASTRA_METRICS_TOKEN uses the same value as ${secretOwners.get(metricsToken)}; a scraper must not hold that secret`);
    }
    const logFormat = String(env.ISHASTRA_LOG_FORMAT || '').trim().toLowerCase();
    if (logFormat && !['json', 'text'].includes(logFormat)) {
      warnings.push('ISHASTRA_LOG_FORMAT must be json or text; text is used');
    }
    if (String(env.ISHASTRA_ERROR_WEBHOOK_URL || '').trim() && !String(env.ISHASTRA_WEBHOOK_ALLOWLIST || '').trim()) {
      warnings.push('ISHASTRA_WEBHOOK_ALLOWLIST is not set; outbound webhooks allow any validated public host');
    }
  }

  return { ok: errors.length === 0, errors, warnings };
}
