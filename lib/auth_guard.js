export function parseCsvList(raw) {
  return String(raw || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function isEmailAllowedByPolicy(email, env = process.env) {
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!cleanEmail || !cleanEmail.includes('@')) {
    return { allowed: false, reason: 'Missing verified email address' };
  }
  const allowedEmails = parseCsvList(env.ISHASTRA_ALLOWED_EMAILS);
  const allowedDomains = parseCsvList(env.ISHASTRA_ALLOWED_DOMAINS);
  // With an API key or a database the server answers on all network addresses, not only on this computer.
  const isReachable = String(env.NODE_ENV || '').toLowerCase() === 'production' || env.ISHASTRA_API_KEY || env.SQL_HOST;

  if (allowedEmails.length === 0 && allowedDomains.length === 0) {
    if (isReachable) {
      return { allowed: false, reason: 'Sign-in allowlist is not configured' };
    }
    return { allowed: true, reason: 'dev_mode_open' };
  }
  if (allowedEmails.includes(cleanEmail)) {
    return { allowed: true, reason: 'email_allowlist' };
  }
  const domain = cleanEmail.split('@')[1];
  if (allowedDomains.includes(domain)) {
    return { allowed: true, reason: 'domain_allowlist' };
  }
  return { allowed: false, reason: `Email domain '${domain}' is not in ISHASTRA_ALLOWED_DOMAINS / ISHASTRA_ALLOWED_EMAILS` };
}

export function checkFirebaseDomainConfig(firebaseConfig, env = process.env) {
  const warnings = [];
  const errors = [];
  const authDomain = String(firebaseConfig?.authDomain || '').trim().toLowerCase();
  const projectId = String(firebaseConfig?.projectId || '').trim();
  const allowedDomains = parseCsvList(env.ISHASTRA_ALLOWED_DOMAINS);
  const allowedEmails = parseCsvList(env.ISHASTRA_ALLOWED_EMAILS);

  if (!projectId) errors.push('firebase-config.json is missing projectId');
  if (!authDomain) warnings.push('firebase-config.json is missing authDomain');

  if (String(env.NODE_ENV || '').toLowerCase() === 'production') {
    if (allowedDomains.length === 0 && allowedEmails.length === 0) {
      errors.push('Production requires ISHASTRA_ALLOWED_DOMAINS or ISHASTRA_ALLOWED_EMAILS');
    }
    if (authDomain.endsWith('.firebaseapp.com') || authDomain.endsWith('.web.app')) {
      warnings.push(`Firebase authDomain (${authDomain}) uses default Firebase hosting domain; verify Authorized Domains in Firebase Console restrict access to your production host.`);
    }
  }
  return { ok: errors.length === 0, errors, warnings, auth_domain: authDomain, allowed_domains: allowedDomains, allowed_emails_count: allowedEmails.length };
}
