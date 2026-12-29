import { SLA_DAYS } from './adapters.js';

const spellings = new Map();

export function canonicalTarget(target) {
  let spelling = spellings.get(target);
  if (spelling === undefined) {
    const url = /^https?:/i.test(target) ? target : `https://${target}`;
    spelling = URL.canParse(url) ? new URL(url).href : String(target).toLowerCase();
    if (spellings.size >= 10_000) spellings.clear();
    spellings.set(target, spelling);
  }
  return spelling;
}

export const isOpenFinding = (f) => f.status !== 'resolved' && f.status !== 'false_positive';

export function recordFinding(existing, reported, now) {
  const reopened = existing?.status === 'resolved';
  const judged = !reopened && /^(human|retest)_/.test(existing?.verification);
  return {
    owner: 'unassigned',
    retest_history: [],
    first_seen: existing?.created_at ?? now,
    ...existing,
    ...reported,
    fix: null,
    status: reopened ? 'open' : existing?.status ?? 'open',
    verification: judged ? existing.verification : reported.verification,
    due_at: (!reopened && existing?.due_at) || now + (SLA_DAYS[reported.severity] ?? 90) * 86400,
    occurrence_count: (existing?.occurrence_count ?? 0) + 1,
    last_seen: now,
  };
}

const SEVERITY_RANK = ['critical', 'high', 'medium', 'low', 'info'];
const NO_GUIDANCE = 'No written fix guidance is stored for this finding. Review the evidence for the check that found it.';
const isoDate = (epoch) => (epoch ? new Date(epoch * 1000).toISOString() : null);

export function buildRemediationBrief(findingsList, { workspaceName = 'Workspace', scope = {}, generatedAt = new Date() } = {}) {
  const rank = (severity) => {
    const i = SEVERITY_RANK.indexOf(severity);
    return i === -1 ? SEVERITY_RANK.length : i;
  };
  const items = (findingsList || [])
    .filter(isOpenFinding)
    .map((f) => ({
      fingerprint: f.fingerprint,
      title: f.title,
      severity: SEVERITY_RANK.includes(f.severity) ? f.severity : 'info',
      status: f.status,
      category: f.category || null,
      cwe: f.cwe || null,
      asset: f.asset || f.location || null,
      owner: f.owner || 'unassigned',
      due_at: isoDate(f.due_at),
      first_seen: isoDate(f.first_seen),
      last_seen: isoDate(f.last_seen),
      remediation: f.remediation || NO_GUIDANCE,
      cvss_score: f.cvss_score ?? null,
      cvss: f.cvss || null,
    }))
    .sort((a, b) => rank(a.severity) - rank(b.severity) || String(a.due_at || '').localeCompare(String(b.due_at || '')));
  const bySeverity = Object.fromEntries(SEVERITY_RANK.map((s) => [s, items.filter((i) => i.severity === s).length]));
  return {
    generated_at: (generatedAt instanceof Date ? generatedAt : new Date(generatedAt)).toISOString(),
    workspace: workspaceName,
    scope: {
      include: scope.include || [],
      exclude: scope.exclude || [],
      allowed_ports: scope.allowed_ports || [80, 443],
      program: scope.program || null,
      authorized_by: scope.authorized_by || null,
      authorization_ref: scope.authorization_ref || null,
      expires_at: scope.expires_at || null,
    },
    summary: { open_findings: items.length, by_severity: bySeverity },
    items,
  };
}

export function renderRemediationBriefMarkdown(brief) {
  const list = (values, empty) => {
    const arr = Array.isArray(values) ? values : values === null || values === undefined ? [] : [values];
    return arr.length ? arr.join(', ') : empty;
  };
  const value = (v) => (v === null || v === undefined || v === '' ? 'Not recorded' : String(v));
  const scopeLines = [
    `- **Authorized:** ${list(brief.scope.include, 'nothing')}`,
    `- **Excluded:** ${list(brief.scope.exclude, 'nothing')}`,
    `- **Ports:** ${list(brief.scope.allowed_ports, 'none')}`,
    `- **Authorized by:** ${value(brief.scope.authorized_by)}`,
    `- **Authorization reference:** ${value(brief.scope.authorization_ref)}`,
    `- **Valid until:** ${value(brief.scope.expires_at)}`,
  ].join('\n');
  const summaryRows = SEVERITY_RANK
    .map((s) => `| ${s[0].toUpperCase()}${s.slice(1)} | ${brief.summary.by_severity[s] ?? 0} |`)
    .join('\n');
  const items = brief.items.map((item, i) => [
    `### ${i + 1}. [${item.severity.toUpperCase()}] ${item.title}`,
    `- **Target:** ${value(item.asset)}`,
    `- **CWE:** ${value(item.cwe)}`,
    item.cvss_score != null ? `- **CVSS:** ${item.cvss_score} (${value(item.cvss)})` : null,
    `- **Status:** ${item.status}`,
    `- **Owner:** ${item.owner}`,
    `- **Due:** ${value(item.due_at)}`,
    `- **First seen:** ${value(item.first_seen)}`,
    `- **Last seen:** ${value(item.last_seen)}`,
    `- **Fingerprint:** ${item.fingerprint}`,
    `- **How to fix:** ${item.remediation}`,
  ].filter(Boolean).join('\n')).join('\n\n');
  return [
    '# IshAstra Remediation Brief',
    '',
    `- **Workspace:** ${brief.workspace}`,
    `- **Generated:** ${brief.generated_at}`,
    `- **Open findings:** ${brief.summary.open_findings}`,
    '',
    '## Scope',
    scopeLines,
    '',
    '## Summary',
    '| Severity | Open findings |',
    '|---|---:|',
    summaryRows,
    '',
    '## Findings',
    items || 'No open findings.',
    '',
  ].join('\n');
}
