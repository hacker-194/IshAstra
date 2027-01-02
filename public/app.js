import { getCurrentUser, getFreshIdToken, initAuth, isAuthRequired, isGoogleAvailable, isGoogleMissing, signInWithGoogle, signOutUser } from '/static/auth.js';
import { createApiClient } from '/static/js/api.js';
import { formatBikramSambat } from '/static/js/bikram_sambat.js';
import { renderTrendsSvg } from '/static/js/charts.js';
import { debounce, downloadFile, downloadJsonFile, formatDate, html, showToast } from '/static/js/dom.js';
import { I18N } from '/static/js/i18n.js';
import { setupSteps } from '/static/js/setup.js';

const REFRESH_MS = 3000;
const GOOGLE_WAIT_MS = 3000;
const PAGE_SIZE = 200;

const stored = (key, values) => (values.includes(localStorage.getItem(key)) ? localStorage.getItem(key) : values[0]);
let lang = stored('ishastra_lang', ['en', 'ne']);
let theme = stored('ishastra_theme', ['light', 'dark']);
let view = 'dashboard';
let apiKey = '';
let overview = null;

const { apiRequest, apiFetch, send, fetchAll } = createApiClient({
  getFreshIdToken,
  getApiKey: () => apiKey,
  async requestMfaCode(problem) {
    setText('mfa-problem', problem);
    return await askInDialog('modal-mfa') ? fieldValue('mfa-code') : '';
  },
});


const byId = (id) => document.getElementById(id);
const setText = (id, text) => { byId(id).textContent = text; };
const fieldValue = (id) => byId(id).value.trim();
const isChecked = (id) => byId(id).checked;
const textLines = (id) => byId(id).value.split(/[\n,]/).map((line) => line.trim()).filter(Boolean);
const text = (name) => String(name ?? '').replace(/_/g, ' ').replace('ptaas', 'independent')
  .replace(/^.|\b(?:api|ci|mfa)\b/g, (part) => part.toUpperCase());
const badge = (label, style = 'tag-neutral') => html`<span class="badge ${style}">${label}</span>`;
const severityBadge = (severity) => badge(text(severity), `severity-${severity}`);
const rowButton = (action, id, label, style = 'btn-ghost') =>
  html`<button class="btn btn-sm ${style}" type="button" data-action="${action}" data-id="${id}">${label}</button>`;
const nepaliDate = (epoch) => (epoch && formatBikramSambat(new Date(epoch * 1000), lang)) || '';
const withNepaliDate = (epoch) => [formatDate(epoch), nepaliDate(epoch)].filter(Boolean).join(' · ');
const dayAndBs = (epoch) => html`${formatDate(epoch)}<div class="cell-note">${nepaliDate(epoch)}</div>`;

async function run(action, control) {
  if (control.ariaBusy === 'true') return;
  control.ariaBusy = 'true';
  const problem = control.closest('dialog, .sign-in')?.querySelector('.form-error');
  if (problem) problem.textContent = '';
  try {
    await action();
  } catch (err) {
    if (problem) problem.textContent = err.message;
    else showToast(err.message, 'error');
  } finally {
    control.ariaBusy = 'false';
  }
}

const on = (id, type, action) => byId(id).addEventListener(type, () => run(action, byId(id)));

function onRowButton(id, actions) {
  byId(id).addEventListener('click', ({ target }) => {
    const button = target.closest('[data-action]');
    if (button) run(() => actions[button.dataset.action](button.dataset.id), button);
  });
}

function onSubmit(id, action) {
  byId(id).addEventListener('submit', (event) => {
    event.preventDefault();
    run(action, byId(id).querySelector('[type="submit"]'));
  });
}

function fillTable(id, rows, rowHtml, emptyText, total = rows.length) {
  const body = byId(id);
  const columns = body.closest('table').querySelectorAll('th').length;
  const note = (content) => html`<tr><td class="table-empty" colspan="${columns}">${content}</td></tr>`;
  const markup = String(rows.length
    ? html`${rows.map(rowHtml)}${total > rows.length ? note(`Showing ${rows.length} of ${total}. Search or filter to find the others.`) : ''}`
    : note(emptyText));
  if (body.shown === markup) return;
  body.shown = markup;
  body.innerHTML = markup;
}

function openModal(id) {
  byId(id).querySelector('form')?.reset();
  const problem = byId(id).querySelector('.form-error:not([id])');
  if (problem) problem.textContent = '';
  byId(id).showModal();
}

const closeModal = (id) => byId(id).close();

function askInDialog(id) {
  byId(id).returnValue = '';
  openModal(id);
  return new Promise((resolve) => {
    byId(id).addEventListener('close', () => resolve(byId(id).returnValue === 'ok'), { once: true });
  });
}

function confirmed(title, explanation, button) {
  setText('confirm-title', title);
  setText('confirm-text', explanation);
  setText('confirm-ok', button);
  return askInDialog('modal-confirm');
}

async function loadSetup() {
  const [mfa, scope, approvals, { total_jobs: scans }] = await Promise.all(
    ['/api/auth/mfa/status', '/api/scope', '/api/approvals', '/api/overview'].map((path) => apiFetch(path)),
  );
  return setupSteps({ mfa, scope, approvals, scans });
}

function showSetup(steps, words) {
  const next = steps.find((step) => !step.done);
  byId('setup').hidden = !next;
  byId('setup-steps').innerHTML = html`${steps.map((step, i) => html`
    <li>
      <a class="action-row" href="#${step.view}">
        <span class="action-row-icon" aria-hidden="true">${step.done ? '✓' : i + 1}</span>
        <span class="action-row-copy"><strong>${words.steps[step.name][0]}</strong><span>${words.steps[step.name][1]}</span></span>
        ${step.done ? badge(words.done, 'severity-low') : ''}${step === next ? badge(words.next, 'tag-info') : ''}
      </a>
    </li>`)}`;
}

async function copy(value) {
  if (!navigator.clipboard) throw new Error('This browser cannot copy here. Select the text and copy it yourself.');
  await navigator.clipboard.writeText(value);
  showToast('Copied', 'success');
}

function showCheck(id, valid, detail) {
  byId(id).innerHTML = html`${valid ? badge('Valid', 'severity-low') : badge('Not valid', 'severity-high')} ${detail}`;
}

async function showTokenCheck(id, request) {
  try {
    const { reason, detail } = await request;
    showCheck(id, true, reason ?? detail);
  } catch (err) {
    showCheck(id, false, err.message);
  }
}


const VIEWS = {
  async dashboard() {
    const [steps, data, controls, activity, trends, trust] = await Promise.all([
      loadSetup(),
      apiFetch('/api/overview'),
      apiFetch('/api/controls/status'),
      apiFetch('/api/audit?limit=6'),
      apiFetch(`/api/findings/trends?days=${fieldValue('trends-days')}`),
      apiFetch('/api/trust'),
    ]);
    const words = I18N[lang];
    return () => {
      showSetup(steps, words.setup);
      setText('kpi-assessments', data.total_jobs);
      setText('kpi-date', nepaliDate(Date.now() / 1000));
      setText('kpi-findings', data.total_findings);
      setText('kpi-findings-note', words.openFindings);
      setText('kpi-targets', data.total_targets);
      setText('kpi-region', data.residency_region);
      setText('kpi-controls', `${controls.summary.attested}/${controls.summary.total}`);
      setText('kpi-audit', controls.audit_chain_valid ? words.auditValid : words.auditInvalid);
      setText('trust-summary', `${data.passports_verified} of ${data.passports_total} passports score 70 or more.${data.enterprise ? ` ${data.active_permits} active testing permit(s).` : ''}`);
      byId('activity-list').innerHTML = html`${activity.audit_logs.map((entry) => html`
        <li class="activity-item">
          <span class="activity-title">${text(entry.event)}</span>
          <span class="activity-meta">${entry.target} · ${formatDate(entry.timestamp)}</span>
        </li>`)}`;
      renderTrendsSvg(byId('trends-chart'), trends.buckets, lang);
      byId('statements-proves').innerHTML = html`${trust.proves.map((line) => html`<li>${line}</li>`)}`;
      byId('statements-limits').innerHTML = html`${trust.does_not_prove.map((line) => html`<li>${line}</li>`)}`;
    };
  },

  async assessments() {
    const filter = new URLSearchParams({ state: fieldValue('assessment-state'), q: fieldValue('assessment-search'), page_size: PAGE_SIZE });
    const { items, total } = await apiFetch(`/api/assess?${filter}`);
    return () => {
      fillTable('assessments-rows', items, (job) => html`
        <tr>
          <td><code>${job.id}</code></td>
          <td class="cell-wrap">${job.target}</td>
          <td>${job.profile}</td>
          <td>${jobBadge(job.state)}</td>
          <td>${isActive(job) ? '—' : job.findings.length}</td>
          <td>${formatDate(job.created_at)}</td>
          <td class="cell-actions">
            ${rowButton('details', job.id, 'Details', 'btn-secondary')}
            ${isActive(job) ? rowButton('cancel', job.id, 'Cancel') : ''}
          </td>
        </tr>`, 'No assessments. Define the scope, then start the first one.', total);
      for (const job of items.filter((j) => !isActive(j) && activeJobs.delete(j.id))) {
        if (job.retest_of) showToast(job.verdict, job.fixed?.some((f) => f.fingerprint === job.retest_of) ? 'success' : 'warning');
        else showToast(`${job.target}: ${job.state}`, job.state === 'completed' ? 'success' : 'warning');
      }
      const active = items.filter(isActive);
      active.forEach((job) => activeJobs.add(job.id));
      if (active.length) refreshTimer = setTimeout(loadView, REFRESH_MS);
    };
  },

  async targets() {
    const filter = new URLSearchParams({ q: fieldValue('target-search'), asset_type: fieldValue('target-type-filter'), page_size: PAGE_SIZE });
    const { items, total } = await apiFetch(`/api/assets?${filter}`);
    return () => fillTable('targets-rows', items, (asset) => html`
      <tr>
        <td class="cell-wrap">${asset.asset}${asset.tags.length ? html`<div class="cell-note">${asset.tags.join(', ')}</div>` : ''}</td>
        <td>${asset.asset_type}</td>
        <td>${text(asset.criticality)}</td>
        <td>${asset.open_finding_count} / ${asset.finding_count}</td>
        <td>${asset.owner}</td>
        <td>${formatDate(asset.last_seen)}</td>
      </tr>`, 'No targets. Add one, or start an assessment.', total);
  },

  async findings() {
    const filter = new URLSearchParams({
      severity: fieldValue('finding-severity'), status: fieldValue('finding-status'), q: fieldValue('finding-search'), page_size: PAGE_SIZE,
    });
    const { items, total } = await apiFetch(`/api/findings?${filter}`);
    return () => {
      findings = new Map(items.map((f) => [f.fingerprint, f]));
      fillTable('findings-rows', items, (f) => html`
        <tr>
          <td><input type="checkbox" value="${f.fingerprint}" aria-label="Select ${f.title}"></td>
          <td class="cell-wrap">${f.title}<div class="cell-note">${[f.cwe, f.category].filter(Boolean).join(' · ')}</div>${f.remediation ? html`<details class="finding-fix"><summary>How to fix</summary><p>${f.remediation}</p></details>` : ''}</td>
          <td>${severityBadge(f.severity)}</td>
          <td>${text(f.status)}${fixNote(f)}</td>
          <td class="cell-wrap">${f.asset}</td>
          <td>${formatDate(f.first_seen)}</td>
          <td>${formatDate(f.last_seen)}</td>
          <td class="cell-actions">
            ${isFixConfirmed(f) ? rowButton('proof', f.fingerprint, 'Proof of fix', 'btn-secondary') : ''}
            ${f.source_tool || isFixConfirmed(f) ? '' : rowButton('retest', f.fingerprint, 'Check the fix', 'btn-secondary')}
            ${overview.enterprise ? rowButton('review', f.fingerprint, 'Record review') : ''}
          </td>
        </tr>`, 'No findings match.', total);
      showSelection();
    };
  },

  async scopes() {
    const scope = await apiFetch('/api/scope');
    return () => showScope(scope);
  },

  async approvals() {
    const [data, domains] = await Promise.all([apiFetch('/api/approvals'), apiFetch('/api/domains')]);
    return () => {
      approvals = new Map(data.items.map((a) => [a.id, a]));
      dnsValues = new Map(domains.items.map((d) => [d.id, d.txt_value]));
      setText('approvals-rule', data.enforcement_enabled
        ? 'This installation refuses every scan without a valid approval.'
        : 'This installation records approvals, but also scans without one. The setting ISHASTRA_REQUIRE_APPROVAL=1 changes that.');
      fillTable('approvals-rows', data.items, (a) => html`
        <tr>
          <td class="cell-wrap">${a.approver_name || a.approver_email}${a.approver_name ? html`<div class="cell-note">${a.approver_email}</div>` : ''}</td>
          <td class="cell-wrap">${a.targets.join(', ')}<div class="cell-note">${approvalLimits(a)}</div></td>
          <td>${dayAndBs(Date.parse(a.expires_at) / 1000)}</td>
          <td class="cell-wrap">${approvalStatus(a)}</td>
          <td class="cell-actions">
            ${a.status === 'pending' && isUsable(a) ? rowButton('approve', a.id, 'Approve', 'btn-secondary') : ''}
            ${a.status === 'pending' ? rowButton('reject', a.id, 'Reject') : ''}
            ${a.status === 'approved' && !a.expired ? rowButton('revoke', a.id, 'Revoke') : ''}
          </td>
        </tr>`, 'No approvals yet. Request the first one below.');
      fillTable('domains-rows', domains.items, (d) => {
        const waiting = d.status === 'pending' && d.expires_at * 1000 > Date.now();
        return html`
        <tr>
          <td class="cell-wrap">${d.domain}</td>
          <td class="cell-wrap"><code>${d.txt_host}</code><div class="cell-note"><code>${d.txt_value}</code></div></td>
          <td>${d.verified_at ? html`${badge('Proven', 'severity-low')}<div class="cell-note">on ${formatDate(d.verified_at)}</div>` : badge(waiting ? 'Waiting for the record' : 'Expired')}</td>
          <td class="cell-actions">
            ${waiting ? rowButton('verify', d.id, 'Check now', 'btn-secondary') : ''}
            ${waiting ? rowButton('copy', d.id, 'Copy value') : ''}
          </td>
        </tr>`;
      }, 'No domains yet.');
    };
  },

  async policies() {
    const { items } = await apiFetch('/api/policies');
    return () => fillTable('policies-rows', items, (p) => html`
      <tr>
        <td class="cell-wrap">${p.name}<div class="cell-note">${p.description}</div></td>
        <td>${p.tenant_id}</td>
        <td>${badge(text(p.status), p.status === 'active' ? 'severity-low' : 'tag-neutral')}</td>
        <td class="cell-wrap">${p.include.join(', ')}${p.exclude.length ? html`<div class="cell-note">without ${p.exclude.join(', ')}</div>` : ''}</td>
        <td>${p.allowed_ports.join(', ')}</td>
        <td>${formatDate(p.updated_at)}</td>
        <td>${rowButton('remove', p.policy_id, 'Delete')}</td>
      </tr>`, 'No policies. Assessments follow the workspace scope only.');
  },

  async permits() {
    const { items } = await apiFetch('/api/permits');
    return () => {
      permitTokens = new Map(items.map((p) => [p.id, p.token]));
      fillTable('permits-rows', items, (p) => html`
        <tr>
          <td>${p.program}<div class="cell-note"><code>${p.id}</code></div></td>
          <td>${p.tester_name}<div class="cell-note">${p.tester_org}</div></td>
          <td class="cell-wrap">${p.hosts.join(', ')}</td>
          <td>${dayAndBs(p.valid_until)}</td>
          <td>${badge(text(p.status), p.status === 'active' ? 'severity-low' : 'tag-neutral')}</td>
          <td class="cell-actions">
            ${rowButton('copy', p.id, 'Copy token', 'btn-secondary')}
            ${p.status === 'active' ? rowButton('revoke', p.id, 'Revoke') : ''}
          </td>
        </tr>`, 'No permits issued.');
    };
  },

  async passports() {
    const { items, summary } = await apiFetch('/api/passports');
    return () => {
      setText('passports-summary', `${summary.verified} of ${summary.total} score 70 or more, average ${summary.avg_score}. Each passport says which points IshAstra checked and which the organization reported.`);
      fillTable('passports-rows', items, (p) => html`
        <tr>
          <td class="cell-wrap">${p.org_name}<div class="cell-note">${p.domain}</div></td>
          <td>${p.category}</td>
          <td>${scoreBadge(p)}</td>
          <td>${p.last_probe ? `${p.last_probe.headers_score}/100` : 'Not checked'}</td>
          <td>${dayAndBs(p.expires_at)}</td>
          <td class="cell-actions">
            ${rowButton('open', p.id, 'Open', 'btn-secondary')}
            ${rowButton('probe', p.id, 'Check headers')}
            ${rowButton('remove', p.id, 'Remove')}
          </td>
        </tr>`, 'No passports issued.');
    };
  },

  async controls() {
    const data = await apiFetch('/api/controls/status');
    return () => showControls(data);
  },

  async incidents() {
    const { items } = await apiFetch('/api/incidents');
    return () => fillTable('incidents-rows', items, (inc) => html`
      <tr>
        <td class="cell-wrap">${inc.title}<div class="cell-note">${inc.incident_type}</div></td>
        <td>${severityBadge(inc.severity)}</td>
        <td>${text(inc.routing)}</td>
        <td>${dayAndBs(Date.parse(inc.reported_at) / 1000)}</td>
        <td class="cell-actions">${rowButton('report', inc.id, 'Download draft', 'btn-secondary')}</td>
      </tr>`, 'No incidents recorded.');
  },

  async evidence() {
    const { items } = await apiFetch('/api/evidence');
    return () => fillTable('evidence-rows', items, (b) => html`
      <tr>
        <td><code>${b.bundle_id}</code></td>
        <td class="cell-wrap">${b.target}</td>
        <td>${b.framework_id}</td>
        <td>${b.residency_region}</td>
        <td>${dayAndBs(Date.parse(b.generated_at) / 1000)}</td>
        <td class="cell-actions">
          ${rowButton('verify', b.bundle_id, 'Verify', 'btn-secondary')}
          ${rowButton('download', b.bundle_id, 'Download')}
        </td>
      </tr>`, 'No bundles. Finish an assessment, then create one.');
  },

  async reviews() {
    const { items } = await apiFetch('/api/ptaas/reviews');
    return () => fillTable('reviews-rows', items, (r) => html`
      <tr>
        <td class="cell-wrap">${r.target}</td>
        <td>${r.reviewer}<div class="cell-note">${r.reviewer_credentials}</div></td>
        <td>${badge(text(r.status), r.status === 'verified' ? 'severity-low' : 'tag-neutral')}</td>
        <td class="cell-wrap">${r.exploitability_notes || 'No result yet'}</td>
        <td>${r.attestation_hash ? html`<code title="${r.attestation_hash}">${r.attestation_hash.slice(0, 14)}…</code>` : '—'}</td>
        <td class="cell-actions">
          ${r.status === 'verified' ? '' : rowButton('verified', r.id, 'Sign off', 'btn-secondary')}
          ${rowButton('retest_requested', r.id, 'Request retest')}
        </td>
      </tr>`, 'No reviews recorded.');
  },

  async audit() {
    const filter = new URLSearchParams({ event: fieldValue('audit-event'), q: fieldValue('audit-search'), limit: PAGE_SIZE });
    const { audit_logs: entries, total_records: total } = await apiFetch(`/api/audit?${filter}`);
    return () => fillTable('audit-rows', entries, (entry) => html`
      <tr>
        <td>${formatDate(entry.timestamp)}</td>
        <td>${text(entry.event)}</td>
        <td>${entry.tenant_id}</td>
        <td class="cell-wrap">${entry.target}</td>
        <td class="cell-wrap">${entry.reason ?? entry.state ?? ''}<div class="cell-note">by ${entry.actor_uid || entry.actor || 'the server'}</div></td>
      </tr>`, 'No entries match.', total);
  },

  async tenants() {
    const { items, tiers } = await apiFetch('/api/tenants');
    return () => fillTable('tenants-rows', items, (tn) => html`
      <tr>
        <td>${tn.name}<div class="cell-note"><code>${tn.tenant_id}</code></div></td>
        <td class="cell-wrap">${tn.email || '—'}</td>
        <td>${tn.admin ? tn.tier : html`
          <select class="select select-auto" data-tenant="${tn.tenant_id}" aria-label="Tier of ${tn.name}">
            ${tiers.map((tier) => (tier === tn.tier ? html`<option selected>${tier}</option>` : html`<option>${tier}</option>`))}
          </select>`}</td>
        <td>${badge(text(tn.status), tn.status === 'active' ? 'severity-low' : 'severity-high')}</td>
        <td>${tn.assessment_count}</td>
        <td>${tn.asset_count}</td>
        <td>${tn.admin ? '' : html`${rowButton('people', tn.tenant_id, 'People')} ${tn.status === 'active' ? rowButton('suspend', tn.tenant_id, 'Suspend') : html`${rowButton('activate', tn.tenant_id, 'Activate')} ${rowButton('delete', tn.tenant_id, 'Delete', 'btn-danger')}`}`}</td>
      </tr>`, 'No tenants.');
  },

  async settings() {
    const [{ keys, available_roles: roles }, mfa, platform, enrolled] = await Promise.all([
      apiFetch('/api/auth/api-keys'),
      apiFetch('/api/auth/mfa/status'),
      overview.is_admin ? apiFetch('/api/settings') : null,
      overview.is_admin ? apiFetch('/api/auth/mfa/people') : null,
    ]);
    return () => {
      byId('btn-new-key').hidden = !roles.length;
      byId('key-role').innerHTML = html`${roles.map((role) => (role === 'operator' ? html`<option selected>${role}</option>` : html`<option>${role}</option>`))}`;
      fillTable('keys-rows', keys, (k) => html`
        <tr>
          <td class="cell-wrap">${k.name}<div class="cell-note">${k.tenant_id}</div></td>
          <td><code>${k.prefix}…</code></td>
          <td>${k.role}</td>
          <td>${k.active ? badge('Active', 'severity-low') : badge('Revoked')}</td>
          <td>${formatDate(k.last_used)}</td>
          <td>${formatDate(k.created_at)}</td>
          <td>${k.active && roles.length ? rowButton('revoke', k.id, 'Revoke') : ''}</td>
        </tr>`, 'No API keys.');
      setText('mfa-status', mfaNote(mfa, roles.length > 0));
      byId('btn-mfa-setup').hidden = mfa.enabled || !roles.length || Boolean(mfa.setup_refused);
      byId('btn-mfa-disable').hidden = !mfa.enabled || !roles.length;
      if (!platform) return;
      enrolledPeople = enrolled.people;
      fillTable('mfa-people-rows', enrolledPeople, (p, i) => html`
        <tr>
          <td class="cell-wrap">${p.key_name ?? p.person}<div class="cell-note">${p.tenant_id}</div></td>
          <td>${formatDate(p.enrolled_at)}</td>
          <td>${formatDate(p.last_verified_at)}</td>
          <td>${rowButton('reset', i, 'Reset')}</td>
        </tr>`, 'Nobody yet.');
      byId('settings-org').value = platform.org_name;
      byId('settings-region').value = platform.residency_region;
      byId('settings-require-mfa').checked = platform.mfa_required;
    };
  },
};


let enrolledPeople = [];

function mfaNote(mfa, needsCodes) {
  if (!needsCodes) return 'Your role is never asked for a code.';
  if (mfa.enabled) return `On. ${mfa.recovery_codes_remaining} recovery code(s) left.`;
  if (mfa.setup_refused) return mfa.setup_refused;
  if (mfa.required) return 'Off. Before you can change the scope, decide an approval or manage keys, you need a code from your own authenticator app.';
  return 'Off. When you turn it on, everybody in this workspace who changes the scope, decides approvals or manages keys needs their own.';
}

let loadTurn = 0;
let refreshTimer;

async function loadView() {
  clearTimeout(refreshTimer);
  loadTurn += 1;
  const turn = loadTurn;
  try {
    const show = await VIEWS[view]();
    if (turn !== loadTurn) return;
    setText('view-problem', '');
    show();
  } catch (err) {
    if (turn === loadTurn) setText('view-problem', err.message);
  }
}

function showTitles() {
  const words = I18N[lang];
  document.documentElement.lang = lang;
  setText('brand-name', words.brand);
  setText('lang-toggle', words.langSwitch);
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = words.ui[el.dataset.i18n]; });
  document.querySelectorAll('[data-view]').forEach((link) => { link.lastElementChild.textContent = words.nav[link.dataset.view]; });
  const [title, description] = words.pages[view];
  setText('page-title', title);
  setText('page-description', description);
  document.title = `${title} · ${words.brand}`;
}

function setSidebarOpen(open) {
  byId('sidebar').classList.toggle('open', open);
  byId('sidebar-overlay').classList.toggle('visible', open);
  byId('menu-btn').ariaExpanded = String(open);
}

function showView() {
  const name = location.hash.slice(1);
  const hidden = (name === 'tenants' && !overview.is_admin) || (['permits', 'reviews'].includes(name) && !overview.enterprise);
  view = name in VIEWS && !hidden ? name : 'dashboard';
  document.querySelectorAll('[data-view]').forEach((link) => {
    if (link.dataset.view === view) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view-panel').forEach((panel) => { panel.hidden = panel.id !== `view-${view}`; });
  setText('view-problem', '');
  setSidebarOpen(false);
  showTitles();
  return loadView();
}

function openView(name) {
  if (location.hash === `#${name}`) return loadView();
  location.hash = name;
  return undefined;
}

let accessTurn = 0;
let shownUser;

async function refreshAccess() {
  accessTurn += 1;
  const turn = accessTurn;
  const user = getCurrentUser();
  let problem = '';
  const data = await apiFetch('/api/overview').catch((err) => {
    if (user || apiKey || !isAuthRequired()) problem = err.message;
    return null;
  });
  if (turn !== accessTurn) return;
  overview = data;
  shownUser = user?.uid;
  document.body.dataset.access = overview ? 'in' : 'out';
  document.body.toggleAttribute('data-admin', Boolean(overview?.is_admin));
  document.body.toggleAttribute('data-enterprise', Boolean(overview?.enterprise));
  if (!problem && isGoogleMissing()) problem = 'Google sign-in does not answer. Check the connection, or a blocker in this browser.';
  setText('sign-in-problem', problem);
  byId('btn-google-sign-in').hidden = !isGoogleAvailable();
  if (!isGoogleAvailable()) byId('sign-in-key').open = true;
  if (!overview) return;
  setText('account-name', user ? user.displayName || user.email : apiKey ? 'API key' : 'No sign-in');
  setText('account-workspace', `${overview.tenant_id} · ${overview.tier}`);
  byId('btn-sign-out').hidden = !user && !apiKey;
  await showView();
}

on('btn-google-sign-in', 'click', async () => {
  await signInWithGoogle();
  await refreshAccess();
});

onSubmit('api-key-form', async () => {
  if (getCurrentUser()) await signOutUser();
  apiKey = fieldValue('api-key-input');
  await refreshAccess();
  if (overview) byId('api-key-form').reset();
  else apiKey = '';
});

on('btn-sign-out', 'click', async () => {
  if (getCurrentUser()) await signOutUser();
  location.reload();
});


on('action-new-assessment', 'click', newAssessment);
on('action-new-policy', 'click', newPolicy);


const isActive = (job) => ['queued', 'running'].includes(job.state);
const activeJobs = new Set();
let openJobId = '';

function jobBadge(state) {
  const styles = { running: 'tag-info', completed: 'severity-low', partial: 'severity-medium', failed: 'severity-high' };
  return badge(text(state), styles[state]);
}

async function newAssessment() {
  if ((await loadSetup()).some((step) => !step.done && ['scopes', 'approvals'].includes(step.view))) {
    openView('dashboard');
    window.scrollTo(0, 0);
    throw new Error(I18N[lang].setup.refused);
  }
  const { items } = await apiFetch('/api/policies');
  byId('assess-policy').innerHTML = html`<option value="">None, the workspace scope applies</option>
    ${items.filter((p) => p.status === 'active').map((p) => html`<option value="${p.policy_id}">${p.name}</option>`)}`;
  openModal('modal-assessment');
}

on('btn-new-assessment', 'click', newAssessment);

onSubmit('assessment-form', async () => {
  const [authHeaders, secondAuthHeaders] = ['assess-auth-headers', 'assess-second-auth-headers'].map((id, i) => {
    const raw = fieldValue(id);
    try {
      return raw ? JSON.parse(raw) : undefined;
    } catch {
      throw new Error(`The sign-in headers${i ? ' of the second account' : ''} must be a JSON object, for example {"Cookie": "session=..."}.`);
    }
  });
  const profile = fieldValue('assess-profile');
  const policyId = fieldValue('assess-policy') || undefined;
  const targets = fieldValue('assess-targets-list').split(/\r?\n/).map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));
  if (targets.length) {
    const batch = await send('POST', '/api/assess/batch', {
      targets, profile, policy_id: policyId, auth_headers: authHeaders, second_auth_headers: secondAuthHeaders, async: true,
    });
    for (const result of batch.results) if (result.job_id) activeJobs.add(result.job_id);
    if (batch.failed) showToast(`${batch.failed} target(s) were refused. Check the scope and approval of each target.`, 'warning');
  } else {
    const target = fieldValue('assess-target');
    if (!target) throw new Error('Enter a target URL or a target list.');
    const job = await send('POST', '/api/assess', {
      target, profile, policy_id: policyId, auth_headers: authHeaders, second_auth_headers: secondAuthHeaders, async: true,
    });
    activeJobs.add(job.id);
  }
  byId('assess-auth-headers').value = '';
  byId('assess-second-auth-headers').value = '';
  closeModal('modal-assessment');
  await openView('assessments');
});

onRowButton('assessments-rows', {
  async details(id) {
    const job = await apiFetch(`/api/assess/${id}`);
    openJobId = id;
    const adapters = job.coverage?.adapters ?? [];
    byId('assessment-detail').innerHTML = html`
      <p class="cell-wrap"><strong>${job.target}</strong> ${jobBadge(job.state)}</p>
      <p>${job.verdict}</p>
      <dl class="facts">
        <dt>Assessment</dt><dd><code>${job.id}</code></dd>
        <dt>Profile</dt><dd>${job.profile}, up to ${job.time_budget_s} s</dd>
        <dt>Started</dt><dd>${withNepaliDate(job.created_at)}</dd>
        <dt>Finished</dt><dd>${formatDate(job.finished_at)}</dd>
        <dt>Data region</dt><dd>${job.residency_region}</dd>
        <dt>Sign-in</dt><dd>${job.authenticated ? 'Yes, with supplied headers' : 'No'}</dd>
      </dl>
      <h3>Findings at the time of the scan (${job.findings.length})</h3>
      <ul class="plain-list">${job.findings.map((f) => html`<li>${severityBadge(f.severity)} ${f.title}</li>`)}</ul>
      ${job.fixed?.length ? html`<h3>Confirmed as fixed (${job.fixed.length})</h3>
      <ul class="plain-list">${job.fixed.map((f) => html`<li>${f.title}</li>`)}</ul>` : ''}
      <h3>Checks</h3>
      <ul class="plain-list">${adapters.map((a) => html`<li>${badge(text(a.state), a.state === 'ok' ? 'severity-low' : 'tag-neutral')} <strong>${a.adapter}</strong> ${a.detail}</li>`)}</ul>`;
    openModal('modal-assessment-detail');
  },
  async cancel(id) {
    await send('POST', `/api/assess/${id}/cancel`);
    activeJobs.delete(id);
    await loadView();
  },
});

on('btn-sarif', 'click', async () => downloadJsonFile(`${openJobId}.sarif`, await apiFetch(`/api/assess/${openJobId}/sarif`)));

on('btn-report', 'click', async () => {
  const report = await apiRequest('/api/reports/executive?format=html');
  byId('report-frame').srcdoc = await report.text();
  openModal('modal-report');
});
on('btn-print-report', 'click', () => byId('report-frame').contentWindow.print());
on('btn-download-report', 'click', () => {
  const report = JSON.parse(byId('report-frame').contentDocument.getElementById('report-data').textContent);
  downloadJsonFile(`${report.report_id}.json`, report);
});

async function showSchedule() {
  const schedule = await apiFetch('/api/schedules');
  byId('sched-enabled').checked = schedule.enabled;
  byId('sched-frequency').value = schedule.frequency;
  byId('sched-profile').value = schedule.profile;
  const day = (iso) => formatDate(iso && Date.parse(iso) / 1000);
  const last = schedule.last_summary;
  setText('sched-times', `Next run: ${day(schedule.next_run_iso)}. Last run: ${day(schedule.last_run_iso)}${last ? `, ${last.success_count} of ${last.target_count} scans started` : ''}.`);
}

on('btn-schedules', 'click', async () => {
  openModal('modal-schedules');
  await showSchedule();
});

onSubmit('schedule-form', async () => {
  await send('POST', '/api/schedules', { enabled: isChecked('sched-enabled'), frequency: fieldValue('sched-frequency'), profile: fieldValue('sched-profile') });
  closeModal('modal-schedules');
  showToast('Schedule saved', 'success');
});

on('btn-run-schedule', 'click', async () => {
  const { summary } = await send('POST', '/api/schedules/run', { async: true });
  if (summary.skipped) throw new Error('A scheduled run is in progress. Try again when it has finished.');
  if (!summary.target_count) throw new Error('Nothing to scan. Add a target that is inside the scope.');
  const refused = summary.results.find((result) => result.error);
  const message = `${summary.success_count} of ${summary.target_count} scans started.${refused ? ` ${refused.target}: ${refused.error}` : ''}`;
  if (!summary.success_count) throw new Error(message);
  showToast(message, refused ? 'warning' : 'success');
  closeModal('modal-schedules');
  await openView('assessments');
});


on('btn-add-target', 'click', () => openModal('modal-target'));

onSubmit('target-form', async () => {
  await send('POST', '/api/assets', {
    asset: fieldValue('target-url'),
    asset_type: fieldValue('target-type'),
    criticality: fieldValue('target-criticality'),
    owner: fieldValue('target-owner'),
    tags: textLines('target-tags'),
  });
  closeModal('modal-target');
  await openView('targets');
});


let findings = new Map();

const isFixConfirmed = (f) => f.status === 'resolved' && Boolean(f.fix);

function fixNote(f) {
  if (f.closing) return html`<div class="cell-note">${f.closing.requested_by} proposes "${text(f.closing.status)}". An approver who is somebody else confirms it by choosing the same status.</div>`;
  if (isFixConfirmed(f)) return html`<div class="cell-note">Confirmed by a new check on ${formatDate(f.fix.verified_at)}</div>`;
  return f.status === 'resolved' ? html`<div class="cell-note">Reported by a person, not checked</div>` : '';
}

const selectedFindings = () => [...byId('findings-rows').querySelectorAll('input:checked')].map((box) => box.value);

function showSelection() {
  const count = selectedFindings().length;
  byId('bulk-form').hidden = !count;
  setText('bulk-count', `${count} selected`);
}

on('findings-rows', 'change', showSelection);

onSubmit('bulk-form', async () => {
  const { updated, waiting } = await send('POST', '/api/findings/bulk', { fingerprints: selectedFindings(), status: fieldValue('bulk-status') });
  showToast(waiting ? `${waiting} finding(s) wait for a second person, ${updated} changed` : `${updated} finding(s) changed`, 'success');
  await loadView();
});

on('btn-export-selected', 'click', () => downloadJsonFile('findings.json', selectedFindings().map((id) => findings.get(id))));
on('btn-export-findings', 'click', async () => downloadJsonFile('findings.json', await fetchAll('/api/findings')));
on('btn-export-brief', 'click', async () => {
  const brief = await apiRequest('/api/remediation-brief?format=markdown');
  downloadFile('remediation-brief.md', await brief.text(), 'text/markdown');
});

on('btn-import-findings', 'click', () => openModal('modal-import'));

onSubmit('import-form', async () => {
  const result = await send('POST', '/api/imports/findings', {
    format: fieldValue('import-format'),
    content: fieldValue('import-content'),
  });
  closeModal('modal-import');
  showToast(`${result.imported} finding(s) imported: ${result.created} new, ${result.updated} updated`, 'success');
  await loadView();
});

onRowButton('findings-rows', {
  async retest(fingerprint) {
    const job = await send('POST', `/api/findings/${fingerprint}/retest`);
    activeJobs.add(job.id);
    showToast('The target is being checked again');
    await openView('assessments');
  },
  async proof(fingerprint) {
    downloadJsonFile(`proof-of-fix-${fingerprint}.json`, await apiFetch(`/api/findings/${fingerprint}/proof`));
    showToast(`Anyone can check this file at ${location.origin}/verify`, 'success');
  },
  review(fingerprint) {
    const finding = findings.get(fingerprint);
    byId('review-form').reset();
    byId('review-target').value = finding.asset;
    nameReviewedFinding(finding);
    openView('reviews');
  },
});


let scopeRegion;

function showScope(scope) {
  scopeRegion = scope.residency_region;
  byId('scope-editor').hidden = true;
  setText('scope-source', scope.configured ? `Source: ${scope.source}` : '');
  const expired = scope.expires_at && Date.parse(scope.expires_at) < Date.now();
  byId('scope-content').innerHTML = scope.configured ? html`
    <dl class="facts">
      <dt>Program</dt><dd>${scope.program}</dd>
      <dt>Authorized by</dt><dd>${scope.authorized_by}</dd>
      <dt>Reference</dt><dd>${scope.authorization_ref}</dd>
      <dt>Hosts</dt><dd class="cell-wrap">${scope.include.join(', ')}</dd>
      <dt>Excluded</dt><dd class="cell-wrap">${scope.exclude.join(', ') || 'None'}</dd>
      <dt>Ports</dt><dd>${scope.allowed_ports.join(', ')}</dd>
      <dt>Valid until</dt><dd>${scope.expires_at ? formatDate(Date.parse(scope.expires_at) / 1000) : 'No end date'} ${expired ? badge('Expired: every assessment is refused', 'severity-high') : ''}</dd>
    </dl>` : 'No scope is defined. Every assessment is refused until you record the written authorization here.';
  const set = (id, value = '') => { byId(id).value = value; };
  set('scope-program', scope.program);
  set('scope-authorized-by', scope.authorized_by);
  set('scope-reference', scope.authorization_ref);
  set('scope-include', scope.include?.join('\n'));
  set('scope-exclude', scope.exclude?.join('\n'));
  set('scope-ports', scope.allowed_ports?.join(', '));
  const end = new Date(scope.expires_at ?? NaN);
  set('scope-expires', Number.isNaN(end.getTime()) ? '' : new Date(end - end.getTimezoneOffset() * 60_000).toISOString().slice(0, 16));
}

on('btn-edit-scope', 'click', () => {
  byId('scope-editor').hidden = false;
  byId('scope-program').focus();
});
on('btn-cancel-scope', 'click', loadView);

onSubmit('scope-form', async () => {
  const end = fieldValue('scope-expires');
  await send('POST', '/api/scope', {
    program: fieldValue('scope-program'),
    authorized_by: fieldValue('scope-authorized-by'),
    authorization_ref: fieldValue('scope-reference'),
    include: textLines('scope-include'),
    exclude: textLines('scope-exclude'),
    allowed_ports: textLines('scope-ports').map(Number),
    residency_region: scopeRegion,
    expires_at: end ? new Date(end).toISOString() : undefined,
  });
  showToast('Scope saved', 'success');
  await loadView();
});

onSubmit('scope-check-form', async () => {
  const { allowed, reason } = await send('POST', '/api/scope/check', { target: fieldValue('scope-check-url') });
  byId('scope-check-result').innerHTML = html`${allowed ? badge('In scope', 'severity-low') : badge('Out of scope', 'severity-high')} ${reason}`;
});


let approvals = new Map();
let dnsValues = new Map();

const isUsable = (a) => a.scope_matches_current && !a.expired;
const approvalLimits = (a) => [
  a.exclude.length && `without ${a.exclude.join(', ')}`, `ports ${a.allowed_ports.join(', ')}`, a.methods.join(', '),
].filter(Boolean).join(' · ');

function approvalStatus(a) {
  const note = (line) => (line ? html`<div class="cell-note">${line}</div>` : '');
  if (a.status === 'revoked') return html`${badge('Revoked')}${note(`by ${a.revoked_by} on ${formatDate(a.revoked_at)}`)}`;
  if (a.status === 'rejected') return html`${badge('Rejected')}${note(`by ${a.decided_by} on ${formatDate(a.decided_at)}`)}${note(a.decision_note)}`;
  if (a.expired) return badge('Expired');
  if (!a.scope_matches_current) return html`${badge('Not valid', 'severity-medium')}${note('The scope was changed. Request a new approval.')}`;
  if (a.status === 'pending') return html`${badge('Waiting', 'tag-info')}${note(`requested by ${a.requester_name}`)}${note(a.justification)}`;
  return html`${badge('Approved', 'severity-low')}${note(`by ${a.decided_by} on ${formatDate(a.decided_at)}`)}${note(a.decision_note)}`;
}

onSubmit('approval-form', async () => {
  const hosts = textLines('approval-hosts');
  await send('POST', '/api/approvals', {
    approver_email: fieldValue('approval-email'),
    approver_name: fieldValue('approval-name'),
    expires_at: new Date(fieldValue('approval-expires')).toISOString(),
    targets: hosts.length ? hosts : undefined,
    justification: fieldValue('approval-reason'),
    methods: isChecked('approval-post') ? ['GET', 'HEAD', 'POST'] : undefined,
  });
  byId('approval-form').reset();
  showToast('Approval requested', 'success');
  await loadView();
});

async function decide(id, decision) {
  const approval = approvals.get(id);
  setText('decision-title', `${text(decision)} this test?`);
  setText('decision-ok', text(decision));
  byId('decision-facts').innerHTML = html`
    <dt>Requested by</dt><dd class="cell-wrap">${approval.requester_name}</dd>
    <dt>Hosts</dt><dd class="cell-wrap">${approval.targets.join(', ')}</dd>
    <dt>Limits</dt><dd class="cell-wrap">${approvalLimits(approval)}</dd>
    <dt>Valid until</dt><dd>${withNepaliDate(Date.parse(approval.expires_at) / 1000)}</dd>`;
  if (!await askInDialog('modal-decision')) return;
  await send('POST', `/api/approvals/${id}/decide`, { decision, note: fieldValue('decision-note') });
  showToast(decision === 'approve' ? 'Approved' : 'Rejected', 'success');
  await loadView();
}

onRowButton('approvals-rows', {
  approve: (id) => decide(id, 'approve'),
  reject: (id) => decide(id, 'reject'),
  async revoke(id) {
    if (!await confirmed('Revoke this approval?', 'Where scans need an approval, those that rely on this one stop at once. This cannot be undone.', 'Revoke')) return;
    await send('POST', `/api/approvals/${id}/revoke`);
    showToast('Approval revoked', 'success');
    await loadView();
  },
});

onSubmit('domain-form', async () => {
  await send('POST', '/api/domains/challenge', { domain: fieldValue('domain-name') });
  byId('domain-form').reset();
  await loadView();
});

onRowButton('domains-rows', {
  copy: (id) => copy(dnsValues.get(id)),
  async verify(id) {
    await send('POST', `/api/domains/${id}/verify`);
    showToast('The domain is proven', 'success');
    await loadView();
  },
});


async function offerTenants(select) {
  if (!overview.is_admin) return;
  const { items } = await apiFetch('/api/tenants');
  select.innerHTML = html`${items.map((tn) => html`<option value="${tn.tenant_id}">${tn.name} (${tn.tenant_id})</option>`)}`;
}

async function newPolicy() {
  await offerTenants(byId('policy-tenant'));
  openModal('modal-policy');
}

on('btn-new-policy', 'click', newPolicy);

onSubmit('policy-form', async () => {
  await send('POST', '/api/policies', {
    name: fieldValue('policy-name'),
    description: fieldValue('policy-description'),
    tenant: fieldValue('policy-tenant') || undefined,
    include: textLines('policy-include'),
    exclude: textLines('policy-exclude'),
    allowed_ports: textLines('policy-ports').map(Number),
  });
  closeModal('modal-policy');
  await openView('policies');
});

onRowButton('policies-rows', {
  async remove(id) {
    if (!await confirmed('Delete this policy?', 'Assessments that name it are refused afterwards.', 'Delete')) return;
    await send('DELETE', `/api/policies/${id}`);
    await loadView();
  },
});


let permitTokens = new Map();

onSubmit('permit-form', async () => {
  await send('POST', '/api/permits', {
    tester_name: fieldValue('permit-tester'),
    tester_org: fieldValue('permit-org') || undefined,
    program: fieldValue('permit-program') || undefined,
    valid_hours: Number(fieldValue('permit-hours')),
    emergency_contact: fieldValue('permit-contact'),
    hosts: textLines('permit-hosts'),
    rules_of_engagement: fieldValue('permit-rules') || undefined,
  });
  byId('permit-form').reset();
  showToast('Permit issued', 'success');
  await loadView();
});

onRowButton('permits-rows', {
  copy: (id) => copy(permitTokens.get(id)),
  async revoke(id) {
    if (!await confirmed('Revoke this permit?', 'The permit is refused by every later check. This cannot be undone.', 'Revoke')) return;
    await send('POST', `/api/permits/${id}/revoke`);
    showToast('Permit revoked', 'success');
    await loadView();
  },
});

onSubmit('permit-verify-form', () => showTokenCheck('permit-verify-result', send('POST', '/api/permits/verify', { token: fieldValue('permit-token') })));


let openPassportId = '';

const scoreBadge = ({ score, tier }) => badge(`${score}/100 · ${tier}`, score >= 70 ? 'severity-low' : score >= 45 ? 'severity-medium' : 'severity-high');

onSubmit('passport-form', async () => {
  await send('POST', '/api/passports', {
    org_name: fieldValue('passport-org'),
    domain: fieldValue('passport-domain'),
    category: fieldValue('passport-category'),
    country: fieldValue('passport-country'),
    signals: {
      backup_dr_tested: isChecked('passport-backup'),
      patch_sla_ready: isChecked('passport-patching'),
      mfa_enabled: isChecked('passport-mfa'),
      independent_review: isChecked('passport-review'),
    },
  });
  byId('passport-form').reset();
  showToast('Passport issued', 'success');
  await loadView();
});

onRowButton('passports-rows', {
  async open(id) {
    const p = await apiFetch(`/api/public/passport/${id}`);
    openPassportId = id;
    byId('passport-card').innerHTML = html`
      <div class="passport-cert">
        <h3>${p.org_name}</h3>
        <p>${p.domain} · ${p.category} · ${p.country}</p>
        <p>${scoreBadge(p)}</p>
        <ul class="plain-list">${p.breakdown.map((b) => html`<li>${b.met ? badge('Yes', 'severity-low') : badge('No')} ${b.label} (${b.points}/${b.max}), ${b.checked_by === 'IshAstra' ? 'checked by IshAstra' : 'reported by the organization'}</li>`)}</ul>
        <dl class="facts">
          <dt>Issued</dt><dd>${withNepaliDate(p.issued_at)}</dd>
          <dt>Valid until</dt><dd>${withNepaliDate(p.expires_at)}</dd>
        </dl>
        <p class="cell-note">This card is not a certification.</p>
      </div>`;
    openModal('modal-passport');
  },
  async probe(id) {
    const { probe } = await send('POST', `/api/passports/${id}/probe`);
    if (probe.mode === 'live_checked') showToast(`Header score ${probe.headers_score}/100 (HTTP ${probe.status_code})`, 'success');
    else showToast(probe.reason || 'The target could not be reached from this server', 'warning');
    await loadView();
  },
  async remove(id) {
    if (!await confirmed('Remove this passport?', 'Its public link stops working. A token that was already shared stays valid until it expires.', 'Remove')) return;
    await send('DELETE', `/api/passports/${id}`);
    await loadView();
  },
});

on('btn-copy-passport', 'click', () => copy(`${location.origin}/api/public/passport/${openPassportId}`));
on('btn-print-passport', 'click', () => window.print());
onSubmit('passport-verify-form', () => showTokenCheck('passport-verify-result', send('POST', '/api/passports/verify', { token: fieldValue('passport-token') })));


function showControls({ summary, controls }) {
  setText('controls-summary', `${summary.attested} of ${summary.total} controls have all the evidence they need.${overview.enterprise ? '' : ' Independent reviews belong to the enterprise edition, so controls that need one stay open.'}`);
  fillTable('controls-rows', controls, (c) => html`
    <tr>
      <td>${c.clause}</td>
      <td class="cell-wrap">${c.title}</td>
      <td>${c.status === 'Attested' ? badge('Complete', 'severity-low') : badge('Incomplete')}</td>
      <td class="cell-wrap">${c.needs.join(', ') || '—'}</td>
    </tr>`, 'No controls.');
}

on('btn-attest', 'click', async () => {
  const data = await send('POST', '/api/controls/attest');
  showControls(data);
  byId('control-bundle').hidden = false;
  byId('control-token').value = data.bundle.token;
  setText('control-verify-result', '');
  showToast(`Signed: ${data.summary.attested} of ${data.summary.total} controls have complete evidence`, 'success');
});

onSubmit('control-verify-form', async () => {
  const { valid, detail } = await send('POST', '/api/controls/auditor/verify', { token: fieldValue('control-token') });
  showCheck('control-verify-result', valid, detail);
});

onSubmit('control-auditor-form', async () => {
  const { link, expires_at: expiresAt } = await send('POST', '/api/controls/auditor/link', {
    valid_hours: Number(fieldValue('control-link-hours')) || 8,
  });
  byId('control-auditor-link').value = link;
  showToast(`Auditor link valid until ${formatDate(Date.parse(expiresAt) / 1000)}`, 'success');
});

on('btn-revoke-auditor-links', 'click', async () => {
  if (!await confirmed('Revoke all auditor links?', 'Every auditor link of this workspace stops working at once.', 'Revoke')) return;
  await send('DELETE', '/api/controls/auditor/links');
  byId('control-auditor-link').value = '';
  showToast('All auditor links were revoked', 'success');
});

onSubmit('incident-form', async () => {
  await send('POST', '/api/incidents', {
    title: fieldValue('incident-title'),
    severity: fieldValue('incident-severity'),
    incident_type: fieldValue('incident-type') || undefined,
    affected_assets: textLines('incident-assets'),
    description: fieldValue('incident-description') || undefined,
  });
  byId('incident-form').reset();
  showToast('Incident draft saved', 'success');
  await loadView();
});

onRowButton('incidents-rows', {
  async report(id) {
    const draft = await apiRequest(`/api/incidents/${id}/report?format=html`);
    downloadFile(`incident-${id}.html`, await draft.text(), 'text/html');
  },
});


async function verifyBundle(bundle) {
  const { valid, detail } = await send('POST', '/api/evidence/verify', { bundle });
  showCheck('evidence-verify-result', valid, detail);
}

onSubmit('evidence-form', async () => {
  const { manifest } = await send('POST', '/api/evidence/generate', { framework_id: fieldValue('evidence-framework'), locale: fieldValue('evidence-locale') });
  showToast(`Bundle ${manifest.bundle_id} created`, 'success');
  await loadView();
});

onRowButton('evidence-rows', {
  async verify(id) {
    const bundle = await apiFetch(`/api/evidence/${id}`);
    byId('evidence-bundle').value = JSON.stringify(bundle, null, 2);
    await verifyBundle(bundle);
    byId('evidence-verify-form').scrollIntoView({ block: 'nearest' });
  },
  download: async (id) => downloadJsonFile(`${id}.json`, await apiFetch(`/api/evidence/${id}`)),
});

onSubmit('evidence-verify-form', async () => {
  let bundle;
  try {
    bundle = JSON.parse(fieldValue('evidence-bundle'));
  } catch {
    showCheck('evidence-verify-result', false, 'This is not JSON.');
    return;
  }
  await verifyBundle(bundle);
});


let reviewedFinding = null;

function nameReviewedFinding(finding) {
  reviewedFinding = finding?.fingerprint;
  setText('review-finding', finding ? `About the finding: ${finding.title}` : '');
}

byId('review-target').addEventListener('input', () => nameReviewedFinding(null));

onSubmit('review-form', async () => {
  await send('POST', '/api/ptaas/reviews', {
    target: fieldValue('review-target'),
    reviewer: fieldValue('review-reviewer'),
    reviewer_credentials: fieldValue('review-credentials') || undefined,
    finding_fingerprint: reviewedFinding,
  });
  byId('review-form').reset();
  nameReviewedFinding(null);
  await loadView();
});

async function recordReviewResult(id, status) {
  if (!await askInDialog('modal-note')) return;
  await send('PATCH', `/api/ptaas/reviews/${id}`, { status, exploitability_notes: fieldValue('review-note') });
  await loadView();
}

onRowButton('reviews-rows', {
  verified: (id) => recordReviewResult(id, 'verified'),
  retest_requested: (id) => recordReviewResult(id, 'retest_requested'),
});


on('btn-verify-audit', 'click', async () => {
  const { valid, detail } = await apiFetch('/api/audit/verify');
  showCheck('audit-verify-result', valid, detail);
});
on('btn-export-audit', 'click', async () => {
  const log = await apiRequest('/api/audit/export?format=ndjson&limit=2000');
  downloadFile('audit-log.ndjson', await log.text(), 'application/x-ndjson');
});


on('btn-new-tenant', 'click', () => openModal('modal-tenant'));

onSubmit('tenant-form', async () => {
  await send('POST', '/api/tenants', {
    tenant_id: fieldValue('tenant-id'),
    display_name: fieldValue('tenant-name'),
    email: fieldValue('tenant-email'),
    tier: fieldValue('tenant-tier'),
  });
  closeModal('modal-tenant');
  await loadView();
});

async function changeTenant(id, change) {
  try {
    await send('PATCH', `/api/tenants/${id}`, change);
    showToast('Tenant saved', 'success');
  } finally {
    byId('tenants-rows').shown = null;
    await loadView();
  }
}

onRowButton('tenants-rows', {
  async suspend(id) {
    if (!await confirmed(`Suspend ${id}?`, 'Its people and API keys lose access, and its running scans stop. The records stay.', 'Suspend')) return;
    await changeTenant(id, { status: 'suspended' });
  },
  activate: (id) => changeTenant(id, { status: 'active' }),
  async delete(id) {
    if (!await confirmed(`Delete ${id} with all its records?`, 'Its scans, findings, evidence, scope, API keys and people are deleted for good. Download what the customer still needs first. The audit log stays, and older backups still contain the records.', 'Delete for good')) return;
    await send('DELETE', `/api/tenants/${id}`);
    showToast('Tenant deleted', 'success');
    await loadView();
  },
  async people(id) {
    const { items } = await apiFetch('/api/tenants');
    openModal('modal-people');
    showPeople(items.find((tn) => tn.tenant_id === id));
  },
});

let team;
function showPeople(tenant) {
  team = tenant;
  setText('modal-people-title', `People of ${team.name}`);
  fillTable('people-rows', Object.entries(team.members ?? {}), ([email, role]) => html`
    <tr><td class="cell-wrap">${email}</td><td>${role}</td><td>${rowButton('remove', email, 'Remove')}</td></tr>`, 'Nobody yet.');
}

async function savePeople(members, message) {
  showPeople(await send('PATCH', `/api/tenants/${team.tenant_id}`, { members }));
  showToast(message, 'success');
}

onSubmit('people-form', async () => {
  const email = fieldValue('person-email').toLowerCase();
  await savePeople({ ...team.members, [email]: fieldValue('person-role') }, `${email} can sign in`);
  byId('people-form').reset();
});
onRowButton('people-rows', {
  async remove(email) {
    const { [email]: _removed, ...others } = team.members;
    await savePeople(others, `${email} has no access any more`);
  },
});
byId('tenants-rows').addEventListener('change', ({ target }) => run(() => changeTenant(target.dataset.tenant, { tier: target.value }), target));


on('btn-new-key', 'click', async () => {
  await offerTenants(byId('key-tenant'));
  openModal('modal-key');
});

onSubmit('key-form', async () => {
  const { key } = await send('POST', '/api/auth/api-keys', {
    name: fieldValue('key-name'),
    role: fieldValue('key-role'),
    tenant_id: fieldValue('key-tenant') || undefined,
  });
  closeModal('modal-key');
  setText('new-key', key);
  openModal('modal-key-created');
  await loadView();
});

on('btn-copy-key', 'click', () => copy(byId('new-key').textContent));
on('modal-key-created', 'close', () => setText('new-key', ''));

onRowButton('keys-rows', {
  async revoke(id) {
    if (!await confirmed('Revoke this API key?', 'Whatever uses it loses access at once. This cannot be undone.', 'Revoke')) return;
    await send('DELETE', `/api/auth/api-keys/${id}`);
    await loadView();
  },
});

on('btn-mfa-setup', 'click', async () => {
  const { secret, otpauth_uri: uri } = await send('POST', '/api/auth/mfa/setup');
  setText('mfa-secret', secret);
  byId('mfa-uri').href = uri;
  byId('mfa-recovery').hidden = true;
  byId('mfa-enable-form').hidden = false;
  byId('mfa-first-code').focus();
});

onSubmit('mfa-enable-form', async () => {
  const { recovery_codes: codes } = await send('POST', '/api/auth/mfa/enable', { code: fieldValue('mfa-first-code') });
  byId('mfa-enable-form').reset();
  byId('mfa-enable-form').hidden = true;
  setText('mfa-secret', '');
  setText('mfa-recovery-codes', codes.join('\n'));
  byId('mfa-recovery').hidden = false;
  await loadView();
});

on('btn-mfa-disable', 'click', async () => {
  await send('POST', '/api/auth/mfa/disable');
  byId('mfa-recovery').hidden = true;
  await loadView();
});

onRowButton('mfa-people-rows', {
  async reset(index) {
    const { tenant_id, person, key_name: keyName } = enrolledPeople[index];
    const name = keyName ?? person;
    if (!await confirmed(`Reset the second factor of ${name}?`, 'The codes stop working at once. Before the next sensitive action a new second factor is needed, under Settings. An API key older than 7 days cannot get one: create a new key instead.', 'Reset')) return;
    await send('POST', '/api/auth/mfa/reset', { tenant_id, person });
    showToast(`Second factor of ${name} reset`, 'success');
    await loadView();
  },
});

onSubmit('settings-form', async () => {
  await send('PATCH', '/api/settings', {
    org_name: fieldValue('settings-org'),
    residency_region: fieldValue('settings-region'),
    mfa_required: isChecked('settings-require-mfa'),
  });
  showToast('Settings saved', 'success');
  await loadView();
});

on('btn-reset', 'click', async () => {
  if (!await confirmed('Delete the records of this workspace?', 'Assessments, targets, findings, policies, evidence, reviews, passports, permits, approvals and incident drafts are deleted for good. Make a backup first.', 'Delete records')) return;
  await send('POST', '/api/workspace/reset');
  showToast('The records were deleted', 'success');
  await loadView();
});


function applyTheme() {
  document.documentElement.dataset.theme = theme;
  byId('theme-toggle').ariaPressed = String(theme === 'dark');
}

on('theme-toggle', 'click', () => {
  theme = theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('ishastra_theme', theme);
  applyTheme();
});

on('lang-toggle', 'click', async () => {
  lang = lang === 'en' ? 'ne' : 'en';
  localStorage.setItem('ishastra_lang', lang);
  showTitles();
  if (overview) await loadView();
});

on('menu-btn', 'click', () => setSidebarOpen(!byId('sidebar').classList.contains('open')));
on('sidebar-overlay', 'click', () => setSidebarOpen(false));
document.addEventListener('keydown', ({ key }) => {
  if (key !== 'Escape' || !byId('sidebar').classList.contains('open')) return;
  setSidebarOpen(false);
  byId('menu-btn').focus();
});

document.addEventListener('click', ({ target }) => {
  if (target.closest('[data-modal-close]')) target.closest('dialog').close();
});
document.addEventListener('input', debounce(({ target }) => {
  if (target.matches('[data-filter]')) loadView();
}, 250));

window.addEventListener('hashchange', async () => {
  if (!overview || location.hash === '#main-content') return;
  showView();
  byId('page-title').focus();
});

window.addEventListener('focus', () => {
  if (overview && view === 'dashboard') loadView();
});

applyTheme();
showTitles();
apiFetch('/api/health').then(({ version }) => setText('version-info', `v${version}`), () => {});
const showAnyway = setTimeout(refreshAccess, GOOGLE_WAIT_MS);
await initAuth((user) => {
  clearTimeout(showAnyway);
  if (overview && user?.uid !== shownUser) location.reload();
  else refreshAccess();
});
if (!isGoogleAvailable()) {
  clearTimeout(showAnyway);
  await refreshAccess();
}
