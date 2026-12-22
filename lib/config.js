// Shared configuration checks for startup and the preflight script.

export const REQUIRED_SECRETS = [
  'ISHASTRA_API_KEY',
  'ISHASTRA_AUDIT_HMAC_KEY',
  'ISHASTRA_BUNDLE_SECRET',
  'ISHASTRA_PASSPORT_SECRET',
];

export const REQUIRED_SQL_VARS = ['SQL_HOST', 'SQL_DB_NAME', 'SQL_USER', 'SQL_PASSWORD'];

const PLACEHOLDER_RE = /(change[-_ ]?me|replace[-_ ]?(me|in[-_ ]?prod)|demo[-_ ]?(secret|key|api))/i;

/**
 * Validates configuration for production. In development it returns ok=true with
 * warnings for anything missing so local preview mode keeps working.
 */
export function validateProductionConfig(env = process.env) {
  const errors = [];
  const warnings = [];
  const isProduction = String(env.NODE_ENV || '').toLowerCase() === 'production';

  for (const name of REQUIRED_SECRETS) {
    const value = String(env[name] || '').trim();
    if (!value) {
      (isProduction ? errors : warnings).push(`${name} is not set`);
    } else if (value.length < 16) {
      (isProduction ? errors : warnings).push(`${name} should be at least 16 characters`);
    } else if (PLACEHOLDER_RE.test(value)) {
      (isProduction ? errors : warnings).push(`${name} still uses a demo/placeholder value`);
    }
  }

  for (const name of REQUIRED_SQL_VARS) {
    if (!String(env[name] || '').trim()) {
      (isProduction ? errors : warnings).push(`${name} is not set (in-memory storage is not safe for production)`);
    }
  }

  if (isProduction) {
    const hasAllowedEmails = String(env.ISHASTRA_ALLOWED_EMAILS || '').split(',').map((s) => s.trim()).filter(Boolean).length > 0;
    const hasAllowedDomains = String(env.ISHASTRA_ALLOWED_DOMAINS || '').split(',').map((s) => s.trim()).filter(Boolean).length > 0;
    if (!hasAllowedEmails && !hasAllowedDomains) {
      errors.push('At least one sign-in allowlist is required in production (set ISHASTRA_ALLOWED_EMAILS or ISHASTRA_ALLOWED_DOMAINS)');
    }
    if (String(env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE || '').trim() === '1') {
      warnings.push('ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE=1 is enabled in production; disable it unless testing local loopback targets');
    }
    if (String(env.ISHASTRA_RATE_LIMIT_DISABLED || '').trim() === '1') {
      warnings.push('ISHASTRA_RATE_LIMIT_DISABLED=1 is enabled in production; API rate limiting is turned off');
    }
    if (String(env.ISHASTRA_AUDIT_FAILURE_MODE || '').trim()) {
      warnings.push('ISHASTRA_AUDIT_FAILURE_MODE is set; remove test fault-injection env vars in production');
    }
    if (!String(env.ISHASTRA_WEBHOOK_ALLOWLIST || '').trim()) {
      warnings.push('ISHASTRA_WEBHOOK_ALLOWLIST is not set; outbound webhooks allow any validated public host');
    }
    if (errors.length === 0 && !String(env.GOOGLE_APPLICATION_CREDENTIALS || '').trim()) {
      warnings.push('GOOGLE_APPLICATION_CREDENTIALS is not set; Firebase Admin uses Application Default Credentials (works on Google Cloud, otherwise set a service account file)');
    }
  }

  return { ok: errors.length === 0, errors, warnings };
}
