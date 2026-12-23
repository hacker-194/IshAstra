export const ADAPTER_LIST = [
  { id: 'ishastra-http', name: 'HTTP & Security Headers', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 5, detail: 'Live scope-gated HTTP/TLS security-header baseline check' },
  { id: 'ishastra-crawl', name: 'Web Crawler', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 15, detail: 'Live scope-gated same-origin crawl (links, directory listing, server banner leakage)' },
  { id: 'ishastra-git-exposure', name: 'Git & Config Exposure', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 5, detail: 'Live scope-gated checks for exposed .git/.env/.svn/backup files' },
  { id: 'ishastra-openapi', name: 'OpenAPI Analyzer', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 8, detail: 'Live scope-gated OpenAPI/Swagger discovery and security-scheme review' },
  { id: 'ishastra-authz', name: 'Authz Differential', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 12, detail: 'Live scope-gated unauthenticated admin/API exposure and header-override differential check' },
  { id: 'ishastra-ssrf-oob', name: 'SSRF & Redirect Surface Check', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live scope-gated open-redirect and risky URL parameter inspection (no OOB callback sent)' },
  { id: 'ishastra-dynamic-validation', name: 'Dynamic Validation', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 20, detail: 'Live scope-gated CORS reflection, cookie flag, and non-destructive canary encoding hygiene check' },
  { id: 'ishastra-mobile', name: 'Mobile App Deep-Link & Config Review', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live scope-gated assetlinks.json / apple-app-site-association check (APK/IPA binary review remains manual)' },
  { id: 'ishastra-cloud-config', name: 'Cloud & Runtime Config Exposure', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 10, detail: 'Live scope-gated runtime/cloud config endpoint check (AWS/Azure/GCP IAM API review requires cloud creds)' },
  { id: 'ishastra-tcp', name: 'TCP Port Scanner', kind: 'builtin', enforcement: 'scope-gate', available: true, time_budget_s: 30, detail: 'Live TCP connect and banner check on the scope-allowed target port' },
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

export const PROFILE_TIME_BUDGETS = {
  'quick-evidence': 15,
  web: 20,
  'web-crawl': 35,
  'web-deep': 120,
  'web-full': 180,
  api: 25,
  'api-deep': 120,
  'api-full': 180,
  mobile: 30,
  'cloud-config': 25,
  ports: 60,
  network: 90,
};

export const SLA_DAYS = { critical: 7, high: 30, medium: 90, low: 180, info: 365 };

export function evaluateAdapterRuns(profile, httpProbe = null, adapterList = ADAPTER_LIST, scanRuns = null) {
  const adapterIds = PROFILES[profile];
  if (!adapterIds) {
    throw new Error(`Unknown assessment profile: ${profile}`);
  }
  const runs = adapterIds.map((adapter) => {
    const meta = adapterList.find((a) => a.id === adapter);
    const timeBudget = meta?.time_budget_s || 15;
    if (adapter === 'ishastra-http') {
      if (!httpProbe) {
        return {
          adapter,
          state: 'not_run',
          elapsed_ms: 0,
          time_budget_s: timeBudget,
          detail: 'No live HTTP probe was executed.',
        };
      }
      if (httpProbe.mode === 'live_checked') {
        return {
          adapter,
          state: 'ok',
          elapsed_ms: Number(httpProbe.elapsed_ms) || 0,
          time_budget_s: timeBudget,
          detail: `Live HTTP posture probe completed (${httpProbe.status_code}, ${Number(httpProbe.elapsed_ms) || 0}ms, header score ${httpProbe.headers_score}/100).`,
        };
      }
      if (httpProbe.mode === 'challenge_blocked') {
        return {
          adapter,
          state: 'blocked',
          elapsed_ms: Number(httpProbe.elapsed_ms) || 0,
          time_budget_s: timeBudget,
          detail: `Anti-bot challenge blocked the live probe (${httpProbe.challenge?.provider || 'challenge'}, HTTP ${httpProbe.status_code || '?'}); headers not scored.`,
        };
      }
      return {
        adapter,
        state: httpProbe.blocked ? 'blocked' : 'unreachable',
        elapsed_ms: 0,
        time_budget_s: timeBudget,
        detail: `Scope-gated HTTP baseline recorded (${httpProbe.mode}: ${httpProbe.reason || 'no live response'}).`,
      };
    }
    const scanned = scanRuns && scanRuns[adapter];
    if (scanned) {
      return {
        adapter,
        state: scanned.state || 'error',
        elapsed_ms: Number(scanned.elapsed_ms) || 0,
        time_budget_s: timeBudget,
        detail: scanned.detail || '',
      };
    }
    return {
      adapter,
      state: meta?.available ? 'not_run' : 'unavailable',
      elapsed_ms: 0,
      time_budget_s: timeBudget,
      detail: meta?.available ? 'Adapter did not run for this job.' : (meta?.detail || 'Unavailable in this runtime'),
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
    if (!probeResult.https_ok) {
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
        evidence: `Live HTTP probe to ${probeResult.target} (${probeResult.status_code}) observed no Content-Security-Policy header.`,
        remediation: 'Enforce a restrictive Content-Security-Policy limiting script-src and frame-ancestors.',
      });
    }
    if (!hdr.x_frame_options) {
      base.push({
        title: 'Missing X-Frame-Options Clickjacking Protection',
        severity: 'low',
        category: 'headers',
        cwe: 'CWE-1021',
        verification: 'live_http_probe',
        confidence: 'high',
        evidence: `Live HTTP probe to ${probeResult.target} did not include X-Frame-Options.`,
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
  } else if (probeResult?.mode !== 'challenge_blocked') {
    const probeDetail = probeResult?.reason ? ` Live probe note: ${probeResult.reason}` : '';
    base.push({
      title: 'HTTP Security Header Baseline Not Verified',
      severity: 'info',
      category: 'headers',
      cwe: 'CWE-693',
      verification: 'manual_review_required',
      confidence: 'low',
      evidence: `No live HTTP probe was executed for ${target} under profile "${profile}".${probeDetail} Verify HSTS, CSP, and X-Frame-Options before audit sign-off.`,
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

export function buildCiSummary(job) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of job.findings || []) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }
  const gatePassed = counts.critical === 0 && counts.high === 0;
  return {
    job_id: job.id,
    target: job.target,
    profile: job.profile,
    ci_gate: gatePassed ? 'pass' : 'fail',
    summary: `IshAstra (${job.profile}): ${(job.findings || []).length} finding(s) — ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium.`,
    counts,
    sarif_url: job.sarif_url,
  };
}
