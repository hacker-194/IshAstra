export const ADAPTER_LIST = [
  { id: 'ishastra-http', name: 'HTTP & Security Headers', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live scope-gated HTTP/TLS security-header baseline check' },
  { id: 'ishastra-crawl', name: 'Web Crawler', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 60, detail: 'Live scope-gated same-origin crawl (links, directory listing, server banner leakage)' },
  { id: 'ishastra-git-exposure', name: 'Git & Config Exposure', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated checks for exposed .git/.env/.svn/backup files' },
  { id: 'ishastra-openapi', name: 'OpenAPI Analyzer', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated OpenAPI/Swagger discovery and security-scheme review' },
  { id: 'ishastra-authz', name: 'Authz Differential', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 45, detail: 'Live scope-gated unauthenticated admin/API exposure and header-override differential check' },
  { id: 'ishastra-ssrf-oob', name: 'SSRF & Redirect Surface Check', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated open-redirect and risky URL parameter inspection (no OOB callback sent)' },
  { id: 'ishastra-dynamic-validation', name: 'Dynamic Validation', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated CORS reflection, cookie flag, and non-destructive canary encoding hygiene check' },
  { id: 'ishastra-mobile', name: 'Mobile App Deep-Link & Config Review', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated assetlinks.json / apple-app-site-association check (APK/IPA binary review remains manual)' },
  { id: 'ishastra-cloud-config', name: 'Cloud & Runtime Config Exposure', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live scope-gated runtime/cloud config endpoint check (AWS/Azure/GCP IAM API review requires cloud creds)' },
  { id: 'ishastra-tcp', name: 'TCP Port Scanner', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live TCP connect and banner check on the scope-allowed target port' },
  { id: 'nmap', name: 'nmap', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 60, detail: 'External binary run only on the scope-allowed target port when nmap is installed and external scanners are enabled' },
  { id: 'nuclei', name: 'Nuclei', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 90, detail: 'External binary run when nuclei is installed and external scanners are enabled (DoS/fuzz/brute-force tags disabled)' },
  { id: 'nikto', name: 'Nikto', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 90, detail: 'External binary run when nikto is installed and external scanners are enabled (tuning 123b)' },
  { id: 'sqlmap', name: 'SQLMap', kind: 'external', enforcement: 'scope-gate', available: false, time_budget_s: 120, detail: 'External binary run on URLs with query parameters at level 1 / risk 1 when installed and external scanners are enabled' },
];

export const PROFILES = {
  'quick-evidence': ['ishastra-http', 'ishastra-git-exposure'],
  web: ['ishastra-http', 'ishastra-git-exposure'],
  'web-crawl': ['ishastra-crawl', 'ishastra-http', 'ishastra-git-exposure'],
  'web-deep': ['ishastra-crawl', 'ishastra-http', 'ishastra-dynamic-validation', 'ishastra-git-exposure', 'nuclei', 'nikto'],
  'web-full': ['ishastra-crawl', 'ishastra-http', 'ishastra-dynamic-validation', 'ishastra-git-exposure', 'nuclei', 'nikto', 'sqlmap'],
  api: ['ishastra-http', 'ishastra-openapi', 'ishastra-git-exposure'],
  'api-deep': ['ishastra-crawl', 'ishastra-http', 'ishastra-openapi', 'ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-git-exposure'],
  'api-full': ['ishastra-crawl', 'ishastra-http', 'ishastra-openapi', 'ishastra-authz', 'ishastra-ssrf-oob', 'ishastra-dynamic-validation', 'ishastra-git-exposure', 'nuclei', 'nikto', 'sqlmap'],
  mobile: ['ishastra-mobile', 'ishastra-openapi'],
  'cloud-config': ['ishastra-cloud-config', 'ishastra-git-exposure'],
  ports: ['ishastra-tcp', 'nmap'],
  network: ['ishastra-http', 'ishastra-tcp', 'nmap', 'ishastra-git-exposure'],
};

// The longest time a profile can take.
export const PROFILE_TIME_BUDGETS = Object.fromEntries(Object.entries(PROFILES).map(([profile, ids]) => [
  profile,
  ids.reduce((sum, id) => sum + ADAPTER_LIST.find((adapter) => adapter.id === id).time_budget_s, 0),
]));

export const SLA_DAYS = { critical: 7, high: 30, medium: 90, low: 180, info: 365 };

function describeProbe(probe) {
  if (!probe) return null;
  const states = { live_checked: 'ok', challenge_blocked: 'blocked' };
  return {
    state: probe.blocked ? 'blocked' : states[probe.mode] ?? 'unreachable',
    elapsed_ms: probe.elapsed_ms,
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
  const adapterIds = PROFILES[profile];
  if (!adapterIds) {
    throw new Error(`Unknown assessment profile: ${profile}`);
  }
  const runs = adapterIds.map((adapter) => {
    const meta = adapterList.find((a) => a.id === adapter);
    const run = adapter === 'ishastra-http' ? describeProbe(httpProbe) : scanRuns?.[adapter];
    return {
      adapter,
      state: run?.state ?? (meta?.available ? 'not_run' : 'unavailable'),
      elapsed_ms: run?.elapsed_ms ?? 0,
      time_budget_s: meta?.time_budget_s ?? 15,
      detail: run?.detail ?? (meta?.available ? 'This check did not run.' : meta?.detail ?? 'Unavailable in this runtime'),
    };
  });

  const okCount = runs.filter((r) => r.state === 'ok').length;
  const hasUnavailable = runs.some((r) => r.state !== 'ok');
  return { runs, okCount, totalCount: runs.length, hasUnavailable };
}

export function synthesizeRawFindings({
  target,
  profile,
  probeResult = null,
  residencyRegion = 'nepal-onprem',
}) {
  const base = [];

  if (probeResult && probeResult.mode === 'live_checked') {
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
    if (base.length === 0) {
      base.push({
        title: 'HTTP Transport & Security Header Baseline Verified',
        severity: 'info',
        category: 'headers',
        cwe: 'CWE-693',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live probe verified HTTPS + all 5 baseline security headers on ${probeResult.target} (${probeResult.headers_score}/100, HTTP ${probeResult.status_code}).`,
        remediation: 'Maintain automated header regression checks in CI/CD.',
      });
    }
  } else if (probeResult && probeResult.mode !== 'challenge_blocked') {
    base.push({
      title: 'HTTP Security Header Baseline Not Verified',
      severity: 'info',
      category: 'headers',
      cwe: 'CWE-693',
      verification: 'manual_review_required',
      confidence: 'low',
      evidence: `The security headers of ${target} were not checked. ${probeResult.reason} Verify HSTS, CSP, and X-Frame-Options before audit sign-off.`,
      remediation: 'Enforce Strict-Transport-Security, Content-Security-Policy, and frame-ancestors at the reverse proxy/gateway.',
    });
  }

  if (profile === 'mobile') {
    base.push({
      title: 'Mobile App API TLS Pinning & Manifest Attestation Pending (NRB CRG §159)',
      severity: 'info',
      category: 'mobile',
      cwe: 'CWE-295',
      verification: 'manual_review_required',
      confidence: 'low',
      evidence: 'Attach signed APK/IPA manifest review and certificate-pinning proof for independent reviewer validation.',
      remediation: 'Verify android:debuggable=false, cleartextTrafficPermitted=false, and TLS certificate pinning.',
    });
  } else if (profile === 'cloud-config') {
    base.push({
      title: 'Cloud Data Residency & Key Management Posture Check',
      severity: 'info',
      category: 'residency',
      cwe: 'CWE-311',
      verification: 'config_check',
      confidence: 'medium',
      evidence: `Current configured workspace residency: ${residencyRegion}. Verify encryption-at-rest and in-country DRC alignment (OJK/NRB/DPDP).`,
      remediation: 'Confirm storage buckets, backups, and KMS keys reside in the approved jurisdiction.',
    });
  }

  return base;
}

export function buildSarifReport(job, appVersion = '4.0.2') {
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
        results: (job.findings || []).map((f) => ({
          ruleId: f.cwe || f.category || 'ishastra-finding',
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
          message: { text: `${f.title} — ${f.evidence || ''}`.trim() },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location || f.asset || job.target },
              },
            },
          ],
        })),
      },
    ],
  };
}

// How many severities, worst first, fail the gate
export const CI_THRESHOLDS = { critical: 1, high: 2, medium: 3, any: 5 };

export function evaluateCiGate(job, failOn = 'high') {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const { severity } of job.findings) counts[Object.hasOwn(counts, severity) ? severity : 'info'] += 1;
  const blocking = Object.keys(counts).slice(0, CI_THRESHOLDS[failOn]).filter((severity) => counts[severity] > 0);
  const ran = `${job.coverage.ok} of ${job.coverage.total} checks ran`;
  if (blocking.length > 0) {
    return { verdict: 'fail', counts, reason: `Found ${blocking.map((s) => `${counts[s]} ${s}`).join(', ')} finding(s); ${ran}.` };
  }
  if (job.coverage.ok === 0 || !['completed', 'partial'].includes(job.state)) {
    return { verdict: 'inconclusive', counts, reason: `Inconclusive: the assessment is ${job.state} and ${ran}.` };
  }
  return { verdict: 'pass', counts, reason: `No finding reaches the '${failOn}' threshold; ${ran}.` };
}

export function buildCiSummary(job) {
  const { verdict, counts } = evaluateCiGate(job);
  return {
    job_id: job.id,
    target: job.target,
    profile: job.profile,
    ci_gate: verdict,
    summary: `IshAstra (${job.profile}): ${job.findings.length} finding(s) — ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium.`,
    counts,
    sarif_url: job.sarif_url,
  };
}
