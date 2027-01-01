import { SLA_DAYS } from './adapters.js';
import { PERMISSIONS, hasPermission } from './permissions.js';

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

// Both take a finding off the list although nothing was repaired.
export const CLOSED_WITHOUT_FIX = ['false_positive', 'risk_accepted'];

// Returns false when the new status waits for an approver who is somebody else.
export function setFindingStatus(finding, status, req) {
  const needsTwo = process.env.ISHASTRA_REQUIRE_INDEPENDENT_APPROVER === '1' && CLOSED_WITHOUT_FIX.includes(status) && status !== finding.status;
  const asked = finding.closing;
  if (needsTwo && !(asked?.status === status && asked.requester_id !== req.person && hasPermission(req.actorRole, PERMISSIONS.SCOPE_WRITE))) {
    finding.closing = { status, requester_id: req.person, requested_by: req.user?.email || req.tenant.name || req.tenant.tenant_id, requested_at: Math.floor(Date.now() / 1000) };
    return false;
  }
  finding.closing = null;
  if (status !== finding.status) {
    finding.status = status;
    finding.fix = null;
    if (finding.verification === 'retest_verified_fixed') finding.verification = 'live_scanner';
  }
  return true;
}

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

const TOP_PATTERNS = 8;

export function correlateFindings(items = []) {
  const worst = (list) => SEVERITY_RANK.find((s) => list.some((i) => i.severity === s)) || 'info';
  const group = (keyFn) => {
    const m = new Map();
    for (const it of items) {
      const key = keyFn(it);
      if (!key) continue;
      if (!m.has(key)) m.set(key, []);
      m.get(key).push(it);
    }
    return m;
  };
  const by_cwe = [...group((i) => i.cwe).entries()]
    .map(([cwe, list]) => ({ cwe, finding_count: list.length, asset_count: new Set(list.map((i) => i.asset)).size, top_severity: worst(list) }))
    .sort((a, b) => b.asset_count - a.asset_count || b.finding_count - a.finding_count)
    .slice(0, TOP_PATTERNS);
  const by_asset = [...group((i) => i.asset).entries()]
    .map(([asset, list]) => ({ asset, finding_count: list.length, top_severity: worst(list) }))
    .sort((a, b) => b.finding_count - a.finding_count)
    .slice(0, TOP_PATTERNS);
  const recurring = items
    .filter((i) => (i.occurrence_count || 1) >= 2)
    .map((i) => ({ fingerprint: i.fingerprint, title: i.title, severity: i.severity, asset: i.asset, occurrence_count: i.occurrence_count }))
    .sort((a, b) => b.occurrence_count - a.occurrence_count)
    .slice(0, TOP_PATTERNS);
  return { by_cwe, by_asset, recurring };
}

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
      occurrence_count: f.occurrence_count || 1,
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
    patterns: correlateFindings(items),
    items,
  };
}

// Titles and fix texts can come from an imported file: they stay one line of text and cannot add headings, links or HTML.
const md = (v) => String(v).replace(/\s+/g, ' ').replace(/[\\`*[\]<>|]/g, '\\$&');

export function renderRemediationBriefMarkdown(brief) {
  const list = (values, empty) => {
    const arr = Array.isArray(values) ? values : values === null || values === undefined ? [] : [values];
    return arr.length ? arr.join(', ').replace(/\s+/g, ' ') : empty;
  };
  const value = (v) => (v === null || v === undefined || v === '' ? 'Not recorded' : md(v));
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
    `### ${i + 1}. [${item.severity.toUpperCase()}] ${md(item.title)}`,
    `- **Target:** ${value(item.asset)}`,
    `- **CWE:** ${value(item.cwe)}`,
    item.cvss_score != null ? `- **CVSS:** ${item.cvss_score} (${value(item.cvss)})` : null,
    `- **Status:** ${item.status}`,
    `- **Owner:** ${md(item.owner)}`,
    `- **Due:** ${value(item.due_at)}`,
    `- **First seen:** ${value(item.first_seen)}`,
    `- **Last seen:** ${value(item.last_seen)}`,
    `- **Fingerprint:** ${item.fingerprint}`,
    `- **How to fix:** ${md(item.remediation)}`,
  ].filter(Boolean).join('\n')).join('\n\n');
  const p = brief.patterns || { by_cwe: [], by_asset: [], recurring: [] };
  const cweLines = p.by_cwe.length
    ? ['**By weakness (CWE):**', '', '| CWE | Findings | Assets | Worst |', '|---|---:|---:|---|',
      ...p.by_cwe.map((c) => `| ${value(c.cwe)} | ${c.finding_count} | ${c.asset_count} | ${c.top_severity} |`)]
    : [];
  const assetLines = p.by_asset.length
    ? ['', '**By asset:**', '', '| Asset | Open findings | Worst |', '|---|---:|---|',
      ...p.by_asset.map((a) => `| ${value(a.asset)} | ${a.finding_count} | ${a.top_severity} |`)]
    : [];
  const recurringLines = p.recurring.length
    ? ['', '**Recurring across runs (seen more than once):**', '',
      ...p.recurring.map((r) => `- [${r.severity.toUpperCase()}] ${md(r.title)} — ${value(r.asset)} (seen ${r.occurrence_count}x)`)]
    : [];
  const patternsSection = [...cweLines, ...assetLines, ...recurringLines];
  return [
    '# IshAstra Remediation Brief',
    '',
    `- **Workspace:** ${md(brief.workspace)}`,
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
    '## Patterns',
    ...(patternsSection.length ? patternsSection : ['No systemic patterns across the open findings.']),
    '',
    '## Findings',
    items || 'No open findings.',
    '',
  ].join('\n');
}
