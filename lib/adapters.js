import { Buffer } from 'node:buffer';

export const ADAPTER_LIST = [
  { id: 'ishastra-http', name: 'HTTP & Security Headers', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live scope-gated HTTP/TLS security-header baseline check' },
  { id: 'ishastra-crawl', name: 'Web Crawler', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 60, detail: 'Live scope-gated same-origin crawl (links, directory listing, server banner leakage)' },
  { id: 'ishastra-git-exposure', name: 'Git & Config Exposure', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated checks for exposed .git/.env/.svn/backup files' },
  { id: 'ishastra-openapi', name: 'OpenAPI Analyzer', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated OpenAPI/Swagger discovery and security-scheme review' },
  { id: 'ishastra-jwt', name: 'JWT Weakness Review', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 15, detail: 'Live scope-gated decode-only review of JSON Web Tokens in responses (alg:none, missing/over-long expiry; no signature or secret testing)' },
  { id: 'ishastra-security-txt', name: 'Security.txt Disclosure Check', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live scope-gated RFC 9116 security.txt vulnerability-disclosure contact check' },
  { id: 'ishastra-authz', name: 'Authz Differential', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 60, detail: 'Live scope-gated unauthenticated admin/API exposure and header-override differential check' },
  { id: 'ishastra-account-access', name: 'Two-Account Access Check', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 90, detail: 'Live scope-gated, read-only comparison of two sign-ins: whether the second account can open records of the first one. Runs when an assessment has two sign-ins.' },
  { id: 'ishastra-ssrf-oob', name: 'SSRF & Redirect Surface Check', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated open-redirect and risky URL parameter inspection (no OOB callback sent)' },
  { id: 'ishastra-dynamic-validation', name: 'Dynamic Validation', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated CORS reflection, cookie flag, and non-destructive canary encoding hygiene check' },
  { id: 'ishastra-secrets', name: 'Public Secret Leak Check', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated check of the page and linked same-origin scripts for live payment keys, private keys and cloud tokens (values are not stored)' },
  { id: 'ishastra-graphql', name: 'GraphQL Introspection', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 15, detail: 'Live scope-gated read-only introspection query against common GraphQL paths (needs POST approval when approvals are required)' },
  { id: 'ishastra-mobile', name: 'Mobile App Deep-Link & Config Review', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated assetlinks.json / apple-app-site-association check (APK/IPA binary review remains manual)' },
  { id: 'ishastra-cloud-config', name: 'Cloud & Runtime Config Exposure', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated runtime/cloud config endpoint check (AWS/Azure/GCP IAM API review requires cloud creds)' },
  { id: 'ishastra-tcp', name: 'TCP Port Scanner', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live TCP connect and banner check on the scope-allowed target port' },
  { id: 'ishastra-active-probe', name: 'Active Injection Probe', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 150, detail: 'Live scope-gated, non-destructive probe of discovered GET parameters and forms for reflected XSS, SQL and LDAP injection, path traversal, server-side template injection, OS command injection and CRLF/response-header injection (benign/computed markers only; no data extraction, no state change)' },
  { id: 'nmap', name: 'nmap', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 60, detail: 'External binary run only on the scope-allowed target port when nmap is installed and external scanners are enabled' },
  { id: 'nuclei', name: 'Nuclei', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 300, detail: 'External binary run when nuclei is installed and external scanners are enabled (HTTP templates only; DoS/fuzz/brute-force tags disabled)' },
  { id: 'nikto', name: 'Nikto', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 600, detail: 'External binary run when nikto is installed and external scanners are enabled (tuning 123b)' },
  { id: 'sqlmap', name: 'SQLMap', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 120, detail: 'External binary run on URLs with query parameters at level 1 / risk 1 when installed and external scanners are enabled' },
];

export const DEFAULT_PROFILE = 'full';
export const PROFILES = {
  full: ['ishastra-crawl', 'ishastra-http', 'ishastra-openapi', 'ishastra-jwt', 'ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-active-probe', 'ishastra-graphql', 'ishastra-secrets', 'ishastra-git-exposure', 'ishastra-cloud-config', 'ishastra-security-txt'],
  'quick-evidence': ['ishastra-http', 'ishastra-git-exposure'],
  web: ['ishastra-http', 'ishastra-git-exposure'],
  'web-crawl': ['ishastra-crawl', 'ishastra-http', 'ishastra-secrets', 'ishastra-git-exposure'],
  'web-deep': ['ishastra-crawl', 'ishastra-http', 'ishastra-dynamic-validation', 'ishastra-active-probe', 'ishastra-secrets', 'ishastra-git-exposure', 'ishastra-security-txt', 'nuclei', 'nikto'],
  'web-full': ['ishastra-crawl', 'ishastra-http', 'ishastra-dynamic-validation', 'ishastra-active-probe', 'ishastra-secrets', 'ishastra-git-exposure', 'ishastra-security-txt', 'nuclei', 'nikto', 'sqlmap'],
  api: ['ishastra-http', 'ishastra-openapi', 'ishastra-git-exposure'],
  'api-deep': ['ishastra-crawl', 'ishastra-http', 'ishastra-openapi', 'ishastra-jwt', 'ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-active-probe', 'ishastra-graphql', 'ishastra-secrets', 'ishastra-git-exposure', 'ishastra-security-txt'],
  'api-full': ['ishastra-crawl', 'ishastra-http', 'ishastra-openapi', 'ishastra-jwt', 'ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-active-probe', 'ishastra-graphql', 'ishastra-secrets', 'ishastra-git-exposure', 'ishastra-security-txt', 'nuclei', 'nikto', 'sqlmap'],
  mobile: ['ishastra-http', 'ishastra-mobile', 'ishastra-openapi'],
  'cloud-config': ['ishastra-http', 'ishastra-cloud-config', 'ishastra-secrets', 'ishastra-git-exposure'],
  ports: ['ishastra-tcp', 'nmap'],
  network: ['ishastra-http', 'ishastra-tcp', 'nmap', 'ishastra-git-exposure'],
};

// Two sign-ins add the comparison of the accounts to any profile.
export const checksOf = (profile, hasTwoAccounts) => [...PROFILES[profile], ...(hasTwoAccounts ? ['ishastra-account-access'] : [])];
export const timeBudgetOf = (ids) => ids.reduce((sum, id) => sum + ADAPTER_LIST.find((adapter) => adapter.id === id).time_budget_s, 0);
export const PROFILE_TIME_BUDGETS = Object.fromEntries(Object.entries(PROFILES).map(([profile, ids]) => [profile, timeBudgetOf(ids)]));

const SERIOUS_FLAWS = { 'ishastra-active-probe': 'injection (such as XSS and SQL injection)', 'ishastra-authz': 'missing access control' };
export function describeUntested(profile) {
  const untested = Object.keys(SERIOUS_FLAWS).filter((id) => !PROFILES[profile].includes(id)).map((id) => SERIOUS_FLAWS[id]);
  return untested.length ? ` Not tested by this profile: ${untested.join(', ')}.` : '';
}

export const SLA_DAYS = { critical: 7, high: 30, medium: 90, low: 180, info: 365 };
export const SEVERITIES = Object.keys(SLA_DAYS); // the worst first

function describeProbe(probe) {
  if (!probe) return null;
  const states = { live_checked: 'ok', challenge_blocked: 'blocked' };
  return {
    state: probe.blocked ? 'blocked' : states[probe.mode] ?? 'unreachable',
    elapsed_ms: probe.elapsed_ms,
    requests: probe.requests,
    detail: probe.mode === 'live_checked'
      ? `Checked the security headers (HTTP ${probe.status_code}, header score ${probe.headers_score}/100).`
      : probe.mode === 'challenge_blocked'
      ? `Anti-bot challenge from ${probe.challenge?.provider || 'the target'} (HTTP ${probe.status_code}); headers were not checked.`
      : probe.reason,
  };
}

const CERTIFICATE_PROBLEMS = {
  DEPTH_ZERO_SELF_SIGNED_CERT: 'it is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'it was issued by a private certificate authority',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'its issuer is unknown',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'its issuer is unknown or the server does not send the intermediate certificate',
  CERT_HAS_EXPIRED: 'it has expired',
  CERT_NOT_YET_VALID: 'it is not valid yet',
  ERR_TLS_CERT_ALTNAME_INVALID: 'it was issued for another host name',
};

export function evaluateAdapterRuns(profile, httpProbe = null, adapterList = ADAPTER_LIST, scanRuns = null) {
  if (!PROFILES[profile]) {
    throw new Error(`Unknown assessment profile: ${profile}`);
  }
  const adapterIds = new Set([...PROFILES[profile], ...Object.keys(scanRuns ?? {})]);
  const runs = [...adapterIds].map((adapter) => {
    const meta = adapterList.find((a) => a.id === adapter);
    const run = adapter === 'ishastra-http' ? describeProbe(httpProbe) : scanRuns?.[adapter];
    return {
      adapter,
      state: run?.state ?? (meta?.available ? 'not_run' : 'unavailable'),
      elapsed_ms: run?.elapsed_ms ?? 0,
      time_budget_s: meta?.time_budget_s ?? 15,
      detail: run?.detail ?? (meta?.available ? 'This check did not run.' : meta?.detail ?? 'Unavailable in this runtime'),
      ...(run?.capped && { capped: true }),
      ...(run?.undecided && { undecided: run.undecided }),
      ...(run?.requests !== undefined && { requests: run.requests }),
    };
  });

  const okCount = runs.filter((r) => r.state === 'ok').length;
  const hasUnavailable = runs.some((r) => r.state !== 'ok');
  return { runs, okCount, totalCount: runs.length, hasUnavailable };
}

export function findingsFromProbe(probeResult) {
  if (probeResult?.mode !== 'live_checked') return [];
  const base = [];
  const hdr = probeResult.headers || {};
  if (probeResult.tls_error) {
    base.push({
      title: 'Untrusted TLS Certificate',
      severity: 'medium',
      category: 'transport',
      cwe: 'CWE-295',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Browsers refuse the certificate of ${probeResult.target}: ${CERTIFICATE_PROBLEMS[probeResult.tls_error] ?? 'it cannot be verified'} (${probeResult.tls_error}).`,
      remediation: 'Install a valid certificate for this host name from a trusted authority. If your organization issued it, start IshAstra with NODE_EXTRA_CA_CERTS set to your CA certificate.',
    });
  } else if (!probeResult.https_ok) {
    base.push({
      title: 'Unencrypted HTTP Transport Allowed',
      severity: 'high',
      category: 'transport',
      cwe: 'CWE-319',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live check against ${probeResult.target} returned HTTP ${probeResult.status_code} over plaintext HTTP.`,
      remediation: 'Redirect all HTTP traffic to HTTPS (TLS 1.2+) and enable HSTS.',
    });
  }
  if (!hdr.strict_transport_security) {
    base.push({
      title: 'Missing Strict-Transport-Security (HSTS) Header',
      severity: 'medium',
      category: 'headers',
      cwe: 'CWE-319',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live HTTP probe to ${probeResult.target} (${probeResult.status_code}) observed no Strict-Transport-Security header.`,
      remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.',
    });
  }
  if (!hdr.content_security_policy) {
    base.push({
      title: 'Missing Content-Security-Policy (CSP) Header',
      severity: 'medium',
      category: 'headers',
      cwe: 'CWE-693',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live HTTP probe to ${probeResult.target} (${probeResult.status_code}) observed no enforced Content-Security-Policy header${hdr.content_security_policy_report_only_value ? '; a report-only policy exists but does not block attacks' : ''}.`,
      remediation: 'Enforce a restrictive Content-Security-Policy limiting script-src and frame-ancestors.',
    });
  }
  if (hdr.strict_transport_security) {
    const maxAge = Number(hdr.hsts_max_age);
    if (hdr.hsts_max_age !== undefined && maxAge === 0) {
      base.push({
        title: 'HSTS Policy Disabled (max-age=0)',
        severity: 'medium',
        category: 'headers',
        cwe: 'CWE-319',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found Strict-Transport-Security with max-age=0, which disables HSTS.`,
        remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains.',
      });
    } else if (maxAge > 0 && maxAge < 15552000) {
      base.push({
        title: 'HSTS max-age Is Too Short',
        severity: 'low',
        category: 'headers',
        cwe: 'CWE-319',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found HSTS max-age=${maxAge}; use at least 15552000 seconds (180 days).`,
        remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains.',
      });
    }
    if (hdr.hsts_include_subdomains === false) {
      base.push({
        title: 'HSTS Does Not Cover Subdomains',
        severity: 'info',
        category: 'headers',
        cwe: 'CWE-319',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found no includeSubDomains directive in HSTS.`,
        remediation: 'Add includeSubDomains after confirming every subdomain uses HTTPS.',
      });
    }
  }
  if (hdr.content_security_policy) {
    if (hdr.csp_restricts_scripts === false) {
      base.push({
        title: 'CSP Has No Script-Source Restriction',
        severity: 'medium',
        category: 'headers',
        cwe: 'CWE-693',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found a CSP without script-src or default-src.`,
        remediation: 'Add script-src or default-src with only required script origins.',
      });
    }
    if (hdr.csp_allows_unsafe_inline === true) {
      base.push({
        title: 'CSP Allows Unsafe Inline Scripts',
        severity: 'medium',
        category: 'headers',
        cwe: 'CWE-693',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found 'unsafe-inline' in script-src/default-src.`,
        remediation: 'Remove unsafe-inline and use nonces or hashes for required inline scripts.',
      });
    }
    if (hdr.csp_allows_unsafe_eval === true) {
      base.push({
        title: 'CSP Allows Unsafe Eval',
        severity: 'medium',
        category: 'headers',
        cwe: 'CWE-693',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found 'unsafe-eval' in script-src/default-src.`,
        remediation: 'Remove unsafe-eval and rewrite code that evaluates strings as script.',
      });
    }
    if (hdr.csp_allows_wildcard === true) {
      base.push({
        title: 'CSP Uses Wildcard Script Source',
        severity: 'low',
        category: 'headers',
        cwe: 'CWE-693',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} found a CSP that accepts scripts from every host.`,
        remediation: 'List only required script origins instead of a wildcard.',
      });
    }
  }
  if (!hdr.x_frame_options) {
    base.push({
      title: 'Missing X-Frame-Options Clickjacking Protection',
      severity: 'low',
      category: 'headers',
      cwe: 'CWE-1021',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live HTTP probe to ${probeResult.target} found neither X-Frame-Options DENY or SAMEORIGIN nor a CSP frame-ancestors rule that limits framing.`,
      remediation: 'Set X-Frame-Options: SAMEORIGIN or DENY alongside CSP frame-ancestors.',
    });
  }
  if (!hdr.x_content_type_options) {
    base.push({
      title: 'Missing X-Content-Type-Options: nosniff Header',
      severity: 'low',
      category: 'headers',
      cwe: 'CWE-16',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live HTTP probe to ${probeResult.target} did not include X-Content-Type-Options: nosniff.`,
      remediation: 'Set X-Content-Type-Options: nosniff on all responses.',
    });
  }
  if (!hdr.referrer_policy) {
    base.push({
      title: 'Missing Referrer-Policy Header',
      severity: 'info',
      category: 'headers',
      cwe: 'CWE-200',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live HTTP probe to ${probeResult.target} did not specify a Referrer-Policy header.`,
      remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
    });
  } else if (['unsafe-url', 'no-referrer-when-downgrade'].includes(String(hdr.referrer_policy_value || '').trim().toLowerCase())) {
    base.push({
      title: 'Weak Referrer-Policy',
      severity: 'low',
      category: 'headers',
      cwe: 'CWE-200',
      verification: 'live_http_probe',
      confidence: 'high',
      evidence: `Live HTTP probe to ${probeResult.target} found Referrer-Policy: ${hdr.referrer_policy_value}.`,
      remediation: 'Use strict-origin-when-cross-origin or no-referrer.',
    });
  }
  return base;
}

export const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]+)?/g;
const YEAR_MS = 365 * 24 * 60 * 60 * 1000;

export function analyzeJwts(text) {
  const decode = (seg) => {
    try {
      const value = JSON.parse(Buffer.from(seg, 'base64url').toString('utf8'));
      return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
    } catch {
      return null;
    }
  };
  const counts = { none: 0, noExp: 0, longExp: 0 };
  let longestExp = null;
  for (const token of text.match(JWT_RE) || []) {
    const [header, payload] = token.split('.').map(decode);
    if (!header || !payload) continue;
    if (typeof header.alg === 'string' && header.alg.toLowerCase() === 'none') counts.none += 1;
    const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : null;
    if (exp === null) counts.noExp += 1;
    else if (exp * 1000 > Date.now() + YEAR_MS) {
      counts.longExp += 1;
      longestExp = Math.max(longestExp ?? 0, exp);
    }
  }
  const seen = (n) => `Seen in ${n} decoded token${n === 1 ? '' : 's'} from the target's own response.`;
  const base = (finding) => ({ category: 'authentication', verification: 'live_scanner', confidence: 'high', ...finding });
  const findings = [];
  if (counts.none) findings.push(base({
    title: 'Response Contains an Unsigned (alg: none) JWT',
    severity: 'high',
    cwe: 'CWE-347',
    evidence: `A JWT in the response declares \`alg: none\` (unsigned), so it carries no signature protection; if the server accepts such a token, authentication can be forged. ${seen(counts.none)}`,
    remediation: 'Reject tokens whose header uses `alg: none` and pin the expected signing algorithm(s) server-side instead of trusting the token\'s own `alg` value.',
  }));
  if (counts.noExp) findings.push(base({
    title: 'JWT Has No Expiry',
    severity: 'medium',
    cwe: 'CWE-613',
    evidence: `JWT has no expiry (\`exp\`) claim, so the token never ages out on its own. ${seen(counts.noExp)}`,
    remediation: 'Issue tokens with a short `exp` claim and reject tokens that have no expiry.',
  }));
  if (counts.longExp) findings.push(base({
    title: 'JWT Expiry Is More Than a Year Away',
    severity: 'low',
    cwe: 'CWE-613',
    evidence: `JWT expiry is more than a year away${Math.abs(longestExp * 1000) <= 8.64e15 ? ` (the decoded \`exp\` is ${new Date(longestExp * 1000).toISOString()})` : ''}. ${seen(counts.longExp)}`,
    remediation: 'Shorten token lifetime: issue short-lived access tokens and use refresh tokens instead of an expiry over a year out.',
  }));
  return findings;
}

const SECTXT_PRESENT_RE = /^(?:contact|expires):/im;

export function analyzeSecurityTxt(body) {
  const base = (finding) => ({ category: 'disclosure', verification: 'live_scanner', confidence: 'high', ...finding });
  if (typeof body === 'string') body = body.replace(/^\uFEFF/, '');
  if (!body || !SECTXT_PRESENT_RE.test(body)) {
    return [base({
      title: 'No security.txt Vulnerability-Disclosure Contact',
      severity: 'low',
      evidence: 'No usable security.txt was found at /.well-known/security.txt or the legacy /security.txt, so the target publishes no machine-readable vulnerability-disclosure contact.',
      remediation: 'Publish /.well-known/security.txt with at least a Contact field (and an Expires field) per RFC 9116.',
    })];
  }
  const findings = [];
  if (!/^contact:[ \t]*\S/im.test(body)) findings.push(base({
    title: 'security.txt Has No Contact Field',
    severity: 'low',
    evidence: 'The published security.txt has no Contact: line, so researchers have no address to report a vulnerability to.',
    remediation: 'Add a Contact field (mailto:, tel: or https: URL) to security.txt per RFC 9116.',
  }));
  const expires = /^expires:[ \t]*(\S.*)$/im.exec(body);
  const expiresMs = expires ? Date.parse(expires[1].trim()) : NaN;
  if (Number.isFinite(expiresMs) && expiresMs < Date.now()) findings.push(base({
    title: 'security.txt Has Expired',
    severity: 'low',
    evidence: `The published security.txt has an Expires date in the past (${new Date(expiresMs).toISOString()}), so it may be stale.`,
    remediation: 'Refresh security.txt and set an Expires field less than a year in the future per RFC 9116.',
  }));
  return findings;
}

export function buildSarifReport(job, appVersion) {
  const rules = new Map();
  const results = (job.findings || []).map((f) => {
    const ruleId = f.cwe || f.category || 'ishastra-finding';
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        shortDescription: { text: f.title || ruleId },
        ...(f.remediation ? { help: { text: f.remediation } } : {}),
      });
    }
    return {
      ruleId,
      level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
      message: { text: [f.title, f.evidence].filter(Boolean).join(': ') },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.location || f.asset || job.target },
          },
        },
      ],
      ...(f.remediation ? { properties: { remediation: f.remediation } } : {}),
    };
  });
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'IshAstra',
            version: appVersion,
            informationUri: 'https://github.com/hacker-194/IshAstra',
          },
        },
        rules: [...rules.values()],
        results,
      },
    ],
  };
}

export const CI_THRESHOLDS = { critical: 1, high: 2, medium: 3, any: 5 };

export function evaluateCiGate(job, failOn = 'high') {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const { severity } of job.findings) counts[Object.hasOwn(counts, severity) ? severity : 'info'] += 1;
  const blocking = Object.keys(counts).slice(0, CI_THRESHOLDS[failOn]).filter((severity) => counts[severity] > 0);
  const ran = `${job.coverage.ok} of ${job.coverage.total} checks ran`;
  if (blocking.length > 0) {
    return { verdict: 'fail', counts, reason: `Found ${blocking.map((s) => `${counts[s]} ${s}`).join(', ')} finding(s); ${ran}.` };
  }
  const unfinished = (job.coverage.adapters ?? [])
    .filter((run) => !run.capped && !['ok', 'unavailable', 'skipped'].includes(run.state))
    .map((run) => `${run.adapter} (${run.state})`);
  if (job.coverage.ok === 0 || unfinished.length || !['completed', 'partial'].includes(job.state)) {
    const missing = unfinished.length ? ` Without a full result: ${unfinished.join(', ')}.` : '';
    return { verdict: 'inconclusive', counts, reason: `Inconclusive: the assessment is ${job.state} and ${ran}.${missing}` };
  }
  return { verdict: 'pass', counts, reason: `No finding reaches the '${failOn}' threshold; ${ran}.${PROFILES[job.profile] ? describeUntested(job.profile) : ''}` };
}

export function buildCiSummary(job) {
  const { verdict, counts } = evaluateCiGate(job);
  return {
    job_id: job.id,
    target: job.target,
    profile: job.profile,
    ci_gate: verdict,
    summary: `IshAstra (${job.profile}): ${job.findings.length} finding(s): ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium.`,
    counts,
    sarif_url: job.sarif_url,
  };
}
