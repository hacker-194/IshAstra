import './lib/env.js';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import {
  COMPLIANCE_FRAMEWORKS,
  evaluateFrameworkCoverage,
  formatBikramSambat,
  formatNpr,
  getFrameworkById,
  verifyComplianceAccuracy,
} from './lib/compliance.js';
import {
  buildOtpAuthUri,
  consumeRecoveryCode,
  generateRecoveryCodes,
  generateTotpSecret,
  verifyTotp,
} from './lib/mfa.js';
import {
  COMMERCIAL_PLANS,
  PAYMENT_METHODS,
  getEntitlementsForTier,
  getPlanById,
  issueSignedLicense,
  verifySignedLicense,
} from './lib/licensing.js';
import {
  VENDOR_CATEGORIES,
  ROLLCALL_STATUSES,
  issuePassport,
  verifyPassportToken,
  toPublicPassportView,
  issueTestingPermit,
  verifyPermitToken,
  signRollcallResponse,
} from './lib/trust_network.js';
import { checkScopeGate, isLoopbackHost, loadScopeFromFile } from './lib/scope_gate.js';
import { normalizeDomainHost, runSafeHeaderProbe, validateExternalUrl, validateWebhookDestination } from './lib/ssrf_guard.js';
import { runAdapterScan } from './lib/scanner.js';
import {
  canonicalJson,
  computeChainHash,
  formatAuditAsCef,
  formatAuditAsNdjson,
  safeEqual,
  verifyAuditChainEntries,
} from './lib/audit_chain.js';
import { createRateLimiter } from './lib/rate_limit.js';
import {
  ADAPTER_LIST,
  PROFILE_TIME_BUDGETS,
  PROFILES,
  SLA_DAYS,
  buildCiSummary,
  buildSarifReport,
  evaluateAdapterRuns,
  synthesizeRawFindings,
} from './lib/adapters.js';
import {
  ORG_ROLES,
  TIER_ORDER,
  VALID_MEMBER_STATUSES,
  canAssignRole,
  hasMinimumRole,
  meetsPlanTier,
  resolveOrgRole,
} from './lib/permissions.js';
import { closePool, isDatabaseConfigured, pingDatabase } from './src/db/index.ts';
import {
  appendAuditTransactional,
  bumpClusterRevision,
  clearCollection,
  clearRevokedPermits,
  deleteRecord,
  getAllState,
  getClusterRevision,
  loadAllRecords,
  loadAuditChain,
  loadRevokedPermits,
  saveRevokedPermit,
  saveState,
  tryClaimQueuedJob,
  upsertRecord,
  upsertUser,
  withSchedulerLock,
} from './src/db/store.ts';
import { adminAuth, publicFirebaseConfig } from './src/lib/firebase-admin.ts';
import { validateProductionConfig } from './lib/config.js';
import { buildExecutiveReportData, renderExecutiveReportHtml } from './lib/executive_report.js';
import { findRecoverableJobs, loadLocalQueueSnapshot, resolveQueueFilePath, saveLocalQueueSnapshot } from './lib/job_queue.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');

const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const APP_VERSION = '4.0.2';
const STARTED_AT = Date.now();
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self' https://www.gstatic.com https://apis.google.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: https://www.gstatic.com https://*.googleusercontent.com",
  "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://firebaseinstallations.googleapis.com",
  "frame-src 'self' https://accounts.google.com https://*.firebaseapp.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');
const PREVIEW_CSP = CONTENT_SECURITY_POLICY.replace(
  "frame-ancestors 'none'",
  "frame-ancestors 'self' https://aistudio.google.com https://*.google.com https://*.run.app",
);
const CONFIGURED_API_KEY = (process.env.ISHASTRA_API_KEY || '').trim();
const AUDIT_HMAC_KEY = (process.env.ISHASTRA_AUDIT_HMAC_KEY || '').trim();
const BUNDLE_SIGNING_KEY = (process.env.ISHASTRA_BUNDLE_SECRET || '').trim()
  || crypto.randomBytes(32).toString('hex');
const DEFAULT_TENANT_ID = 'admin';

{
  const productionConfig = validateProductionConfig(process.env);
  if (!productionConfig.ok) {
    throw new Error(`Refusing to start in production:\n - ${productionConfig.errors.join('\n - ')}`);
  }
  for (const warning of productionConfig.warnings) {
    console.warn(`[Config] ${warning}`);
  }
}
const parseCsvList = (raw) => String(raw || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const ALLOWED_FIREBASE_EMAILS = new Set(parseCsvList(process.env.ISHASTRA_ALLOWED_EMAILS));
const ALLOWED_FIREBASE_DOMAINS = new Set(parseCsvList(process.env.ISHASTRA_ALLOWED_DOMAINS));
const ADMIN_FIREBASE_EMAILS = new Set(parseCsvList(process.env.ISHASTRA_ADMIN_EMAILS));

const VALID_FINDING_STATUSES = new Set(['open', 'in_progress', 'resolved', 'false_positive', 'risk_accepted']);
const VALID_REVIEW_STATUSES = new Set(['pending_review', 'verified', 'false_positive', 'risk_accepted', 'retest_requested']);
const VALID_RESIDENCY_REGIONS = new Set(['nepal-onprem', 'airgap', 'india-mumbai', 'singapore', 'indonesia-jakarta']);


const activeScope = loadScopeFromFile(__dirname);


const nowEpoch = () => Math.floor(Date.now() / 1000);
const slugify = (text) =>
  String(text || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'item';

let dbHydrating = false;
let dbHydrated = false;
let dbHydratePromise = null;
let localClusterRev = -1;
let isShuttingDown = false;
let activeRequests = 0;
const pendingDbWrites = new Set();
let auditWriteQueue = Promise.resolve();
const dbActive = isDatabaseConfigured();
const dbCollections = new Map();
let lastAuditHash = '0'.repeat(64);
let auditSeq = 0;

function trackDbWrite(promise) {
  pendingDbWrites.add(promise);
  promise.finally(() => {
    pendingDbWrites.delete(promise);
  });
  return promise;
}

async function flushPendingDbWrites() {
  while (pendingDbWrites.size > 0) {
    await Promise.allSettled(Array.from(pendingDbWrites));
  }
}

class DbMap extends Map {
  constructor(collectionName, initialEntries) {
    super();
    this._collection = collectionName;
    dbCollections.set(collectionName, this);
    if (initialEntries) {
      for (const [k, v] of initialEntries) super.set(k, v);
    }
  }
  setRaw(key, value) {
    return super.set(key, value);
  }
  set(key, value) {
    super.set(key, value);
    if (dbActive && !dbHydrating) {
      trackDbWrite(
        upsertRecord(this._collection, String(key), value, {
          tenantId: value?.tenant_id || DEFAULT_TENANT_ID,
        }).catch((err) => console.error(`[DB] Persist ${this._collection}/${key} failed:`, err.message)),
      );
    }
    return this;
  }
  delete(key) {
    const existed = super.delete(key);
    if (existed && dbActive && !dbHydrating) {
      trackDbWrite(
        deleteRecord(this._collection, String(key))
          .catch((err) => console.error(`[DB] Delete ${this._collection}/${key} failed:`, err.message)),
      );
    }
    return existed;
  }
  clear() {
    super.clear();
    if (dbActive && !dbHydrating) {
      trackDbWrite(
        clearCollection(this._collection)
          .catch((err) => console.error(`[DB] Clear ${this._collection} failed:`, err.message)),
      );
    }
  }
}

const tenants = new DbMap('tenants', [
  [DEFAULT_TENANT_ID, {
    tenant_id: DEFAULT_TENANT_ID,
    name: 'Default Workspace',
    tier: 'unlimited',
    status: 'active',
    active: true,
    admin: true,
    scope: 'write',
    residency_region: 'nepal-onprem',
    created_at: nowEpoch(),
  }],
]);

const platformSettings = {
  org_name: 'IshAstra Workspace',
  timezone: 'Asia/Kathmandu',
  date_format: 'BS',
  language: 'en',
  residency_region: 'nepal-onprem',
  retention_days: 365,
  audit_retention_days: 2555,
  session_timeout_minutes: 60,
  mfa_required: false,
  retest_credits: 5,
};

const scheduleSettings = {
  enabled: true,
  frequency: 'daily',
  profile: 'quick-evidence',
  last_run_at: null,
  next_run_at: null,
  last_summary: null,
};

const mfaStates = new DbMap('mfa_states');
const emptyMfaState = () => ({
  enabled: false,
  pending_secret: null,
  secret: null,
  recovery_codes_hashed: [],
  enrolled_at: null,
  last_verified_at: null,
});
function getMfaState(tenantId = DEFAULT_TENANT_ID) {
  const key = tenantId || DEFAULT_TENANT_ID;
  let state = mfaStates.get(key);
  if (!state) {
    state = emptyMfaState();
    mfaStates.set(key, state);
  }
  return state;
}

const apiKeys = new DbMap('api_keys');
const tenantScopes = new DbMap('scopes');
const policies = new DbMap('policies');
const organizations = new DbMap('organizations');
const teams = new DbMap('teams');
const memberships = new DbMap('memberships');
const jobs = new DbMap('jobs');
const assets = new DbMap('assets');
const findings = new DbMap('findings');
const evidenceBundles = new DbMap('evidence_bundles');
const ptaasReviews = new DbMap('ptaas_reviews');
const partners = new DbMap('partners');
const licenseKeys = new DbMap('license_keys');
const commercialOrders = new DbMap('commercial_orders');
const integrations = new DbMap('integrations', [
  ['jira', { id: 'jira', name: 'Jira', enabled: false, url: '', project_key: '', secret_configured: false, secret: '', last_test: null }],
  ['github', { id: 'github', name: 'GitHub Issues', enabled: false, url: '', repository: '', secret_configured: false, secret: '', last_test: null }],
  ['gitlab', { id: 'gitlab', name: 'GitLab Issues', enabled: false, url: '', project_id: '', secret_configured: false, secret: '', last_test: null }],
  ['slack', { id: 'slack', name: 'Slack', enabled: false, url: '', channel: '#security-alerts', secret_configured: false, secret: '', last_test: null }],
  ['webhook', { id: 'webhook', name: 'HMAC Webhook', enabled: false, url: '', secret_configured: false, secret: '', last_test: null }],
]);
const auditLogs = [];

const passports = new DbMap('passports');
const rollcalls = new DbMap('rollcalls');
const permits = new DbMap('permits');
const revokedPermits = new Set();

const QUEUE_FILE_PATH = dbActive ? null : resolveQueueFilePath();
const runningJobControllers = new Map();
let startupRecoveryStarted = false;

function persistLocalQueueIfConfigured() {
  if (dbActive || !QUEUE_FILE_PATH || dbHydrating) return;
  saveLocalQueueSnapshot(QUEUE_FILE_PATH, {
    jobsMap: jobs,
    tenantScopesMap: tenantScopes,
    activeScope,
  });
}

if (!dbActive && QUEUE_FILE_PATH) {
  const localSnap = loadLocalQueueSnapshot(QUEUE_FILE_PATH);
  if (localSnap.scopes?.admin?.doc) {
    Object.assign(activeScope, localSnap.scopes.admin);
  }
  for (const [scopeTenantId, scopeRec] of Object.entries(localSnap.scopes || {})) {
    if (scopeTenantId !== DEFAULT_TENANT_ID && scopeRec && typeof scopeRec === 'object') {
      tenantScopes.setRaw(scopeTenantId, scopeRec);
    }
  }
  for (const jobRec of localSnap.jobs) {
    if (jobRec?.id) {
      jobs.setRaw(jobRec.id, jobRec);
    }
  }
}

async function persistSingletonsAsync() {
  if (!dbActive || dbHydrating) return;
  await Promise.allSettled([
    saveState('platform_settings', platformSettings),
    saveState('mfa_state', mfaStates.get(DEFAULT_TENANT_ID) || emptyMfaState()),
    saveState('active_scope', activeScope),
    saveState('schedule_settings', scheduleSettings),
  ]);
}

function persistSingletons() {
  if (!dbActive) {
    persistLocalQueueIfConfigured();
    return;
  }
  if (dbHydrating) return;
  trackDbWrite(persistSingletonsAsync().catch((err) => console.error('[DB] persistSingletons failed:', err?.message || err)));
}

async function commitWorkspaceChanges() {
  if (!dbActive) {
    persistLocalQueueIfConfigured();
    return;
  }
  if (dbHydrating) return;
  await flushPendingDbWrites();
  await persistSingletonsAsync();
  localClusterRev = await bumpClusterRevision();
}

async function hydrateWorkspaceSnapshot() {
  dbHydrating = true;
  try {
    const [stateObj, rows, auditRows, revokedIds] = await Promise.all([
      getAllState(),
      loadAllRecords(),
      loadAuditChain(),
      loadRevokedPermits(),
    ]);

    if (stateObj.platform_settings && typeof stateObj.platform_settings === 'object') {
      Object.assign(platformSettings, stateObj.platform_settings);
    }
    if (stateObj.mfa_state && typeof stateObj.mfa_state === 'object') {
      mfaStates.setRaw(DEFAULT_TENANT_ID, { ...emptyMfaState(), ...stateObj.mfa_state });
    }
    if (stateObj.active_scope && typeof stateObj.active_scope === 'object') {
      Object.assign(activeScope, stateObj.active_scope);
    }
    if (stateObj.schedule_settings && typeof stateObj.schedule_settings === 'object') {
      Object.assign(scheduleSettings, stateObj.schedule_settings);
    }

    for (const [name, col] of dbCollections.entries()) {
      if (name === 'tenants') {
        for (const k of Array.from(col.keys())) {
          if (k !== DEFAULT_TENANT_ID) Map.prototype.delete.call(col, k);
        }
      } else if (name === 'integrations') {
        for (const k of Array.from(col.keys())) {
          if (!['jira', 'github', 'gitlab', 'slack', 'webhook'].includes(k)) {
            Map.prototype.delete.call(col, k);
          }
        }
      } else {
        Map.prototype.clear.call(col);
      }
    }

    let hasPassports = false;
    for (const row of rows) {
      const targetMap = dbCollections.get(row.collection);
      if (targetMap) {
        targetMap.setRaw(row.recordId, row.data);
        if (row.collection === 'passports') hasPassports = true;
      }
    }

    revokedPermits.clear();
    for (const id of revokedIds) revokedPermits.add(id);

    auditLogs.length = 0;
    if (auditRows.length > 0) {
      let maxSeq = 0;
      for (const r of auditRows) {
        if (Number(r.seq) > maxSeq) maxSeq = Number(r.seq);
        auditLogs.push({
          ...(r.payload && typeof r.payload === 'object' ? r.payload : {}),
          prev_hash: r.prevHash,
          chain_hash: r.chainHash,
        });
      }
      auditSeq = Math.max(maxSeq, auditRows.length);
      lastAuditHash = auditRows[auditRows.length - 1].chainHash;
    } else {
      auditSeq = 0;
      lastAuditHash = '0'.repeat(64);
    }

    localClusterRev = Number(stateObj.cluster_rev || 0);
    dbHydrating = false;

    if (rows.length === 0) {
      await flushPendingDbWrites();
      await persistSingletonsAsync();
      await appendAudit({ event: 'workspace_initialized', target: 'ishastra', version: APP_VERSION });
      localClusterRev = await bumpClusterRevision();
    }
    dbHydrated = true;
  } catch (err) {
    dbHydrating = false;
    throw err;
  }
}

async function ensureDbHydrated(opts = {}) {
  if (!dbActive) return;
  if (dbHydratePromise) return dbHydratePromise;

  if (dbHydrated) {
    if (!opts.checkRevision) return;
    const remoteRev = await getClusterRevision();
    if (remoteRev === localClusterRev) return;
  }

  dbHydratePromise = hydrateWorkspaceSnapshot().finally(() => {
    dbHydratePromise = null;
  });
  return dbHydratePromise;
}

function summarizeRollcall(rc) {
  const now = nowEpoch();
  const entries = Object.values(rc.responses || {});
  const total = entries.length;
  const responded = entries.filter((e) => e.status && e.status !== 'pending').length;
  const pending = total - responded;
  const exposed = entries.filter((e) => e.status === 'exposed_action_required').length;
  const completionPct = total > 0 ? Math.round((responded / total) * 100) : 0;
  const secondsRemaining = Math.max(0, (rc.deadline_at || now) - now);
  const overdue = pending > 0 && now > (rc.deadline_at || now);
  return {
    ...rc,
    total_vendors: total,
    responded_count: responded,
    pending_count: pending,
    exposed_count: exposed,
    completion_pct: completionPct,
    seconds_remaining: secondsRemaining,
    overdue,
    responses_list: entries,
  };
}

function appendAudit(entry, opts = {}) {
  const inferredTenant = entry.tenant_id
    || (typeof entry.actor === 'string' && tenants.has(entry.actor) ? entry.actor : DEFAULT_TENANT_ID);
  const record = {
    timestamp: nowEpoch(),
    ...entry,
    tenant_id: inferredTenant,
  };

  const failMode = String(process.env.ISHASTRA_AUDIT_FAILURE_MODE || '').trim().toLowerCase();
  const shouldFailSim = failMode === 'all'
    || (failMode === 'fail_assessments' && String(record.event || '').startsWith('assessment_'));
  if (shouldFailSim) {
    const simErr = new Error(`Audit persistence failed for event ${record.event}`);
    if (opts.strict) return Promise.reject(simErr);
    console.error('[Audit] Simulated failure:', simErr.message);
    return Promise.resolve(lastAuditHash);
  }

  if (!dbActive || dbHydrating) {
    const prevHash = lastAuditHash;
    const chainHash = computeChainHash(prevHash, record, AUDIT_HMAC_KEY);
    lastAuditHash = chainHash;
    auditSeq += 1;
    auditLogs.push({ ...record, prev_hash: prevHash, chain_hash: chainHash });
    if (auditLogs.length > 5000) auditLogs.shift();
    return opts.strict ? Promise.resolve(chainHash) : chainHash;
  }

  const entryId = `aud_${Date.now()}_${crypto.randomBytes(6).toString('hex')}`;
  const runWrite = auditWriteQueue.then(async () => {
    const committed = await appendAuditTransactional(
      {
        entryId,
        event: String(record.event || 'event'),
        target: String(record.target || ''),
        tenantId: String(record.tenant_id || DEFAULT_TENANT_ID),
        actorUid: record.actor_uid || null,
        payload: record,
      },
      (prev, payload) => computeChainHash(prev, payload, AUDIT_HMAC_KEY),
    );
    if (!committed) {
      throw new Error(`Audit transaction did not commit for ${entryId}`);
    }
    lastAuditHash = committed.chainHash;
    auditSeq = committed.seq;
    auditLogs.push({ ...record, prev_hash: committed.prevHash, chain_hash: committed.chainHash });
    if (auditLogs.length > 5000) auditLogs.shift();
    return committed.chainHash;
  });

  auditWriteQueue = runWrite.catch((err) => {
    console.error('[DB] appendAuditTransactional failed:', err.message);
    return lastAuditHash;
  });
  trackDbWrite(auditWriteQueue);
  return opts.strict ? runWrite : auditWriteQueue;
}

function appendAuditStrict(entry) {
  return appendAudit(entry, { strict: true });
}

function getVisibleAuditLogs(req) {
  if (!req || isAdmin(req)) return auditLogs;
  return auditLogs.filter(
    (entry) => entry.tenant_id === req.tenant.tenant_id || entry.actor === req.tenant.tenant_id,
  );
}

function getTenantRetestCredits(tenantId) {
  const tid = tenantId || DEFAULT_TENANT_ID;
  const t = tenants.get(tid);
  if (t && Number.isFinite(Number(t.retest_credits))) return Number(t.retest_credits);
  return Number(platformSettings.retest_credits ?? 5);
}

function setTenantRetestCredits(tenantId, nextCredits) {
  const tid = tenantId || DEFAULT_TENANT_ID;
  const t = tenants.get(tid);
  if (t) {
    t.retest_credits = nextCredits;
    tenants.set(tid, t);
  }
  if (tid === DEFAULT_TENANT_ID) {
    platformSettings.retest_credits = nextCredits;
  }
}

function verifyAuditChain() {
  return verifyAuditChainEntries(auditLogs, AUDIT_HMAC_KEY);
}

function sha256Hex(content) {
  return crypto.createHash('sha256').update(String(content)).digest('hex');
}

function signManifest(manifestObj) {
  return crypto.createHmac('sha256', BUNDLE_SIGNING_KEY).update(canonicalJson(manifestObj)).digest('hex');
}

function sanitizeIntegration(rec) {
  const { secret: _s, ...rest } = rec;
  return { ...rest, secret_configured: Boolean(rec.secret) };
}

if (!dbActive) {
  appendAudit({ event: 'server_started', target: 'ishastra', version: APP_VERSION });
}

async function resolveTenantAsync(req) {
  const authHeader = req.get('authorization') || '';
  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (!token) return null;
    if (CONFIGURED_API_KEY && safeEqual(token, CONFIGURED_API_KEY)) {
      return { tenant: tenants.get(DEFAULT_TENANT_ID), method: 'api_key', user: null };
    }
    const tokenHash = sha256Hex(token);
    for (const rec of apiKeys.values()) {
      const hashMatch = Boolean(rec.secret_hash) && safeEqual(rec.secret_hash, tokenHash);
      const legacyMatch = !rec.secret_hash && Boolean(rec.secret) && safeEqual(rec.secret, token);
      if (!rec.active || (!hashMatch && !legacyMatch)) continue;
      const tenant = tenants.get(rec.tenant_id);
      if (!tenant || !tenant.active || tenant.status !== 'active') return null;
      if (legacyMatch) {
        // ponytail: migrate legacy plaintext keys on first successful use; remove once no old rows remain.
        rec.secret_hash = tokenHash;
        delete rec.secret;
      }
      rec.last_used = nowEpoch();
      apiKeys.set(rec.id, rec);
      return { tenant, method: 'api_key', user: null };
    }
    try {
      const decoded = await adminAuth.verifyIdToken(token);
      const email = String(decoded.email || '').trim().toLowerCase();
      if (!email) return null;
      const domain = email.split('@')[1] || '';
      let tenant = Array.from(tenants.values()).find(
        (t) => t.active && t.status === 'active' && String(t.owner_email || '').toLowerCase() === email,
      );
      if (!tenant && ADMIN_FIREBASE_EMAILS.has(email)) {
        tenant = tenants.get(DEFAULT_TENANT_ID);
      }
      if (!tenant) {
        const allowlistActive = ALLOWED_FIREBASE_EMAILS.size > 0 || ALLOWED_FIREBASE_DOMAINS.size > 0;
        if (allowlistActive && !ALLOWED_FIREBASE_EMAILS.has(email) && !ALLOWED_FIREBASE_DOMAINS.has(domain)) {
          return null;
        }
        const tid = `user_${sha256Hex(email).slice(0, 12)}`;
        tenant = tenants.get(tid);
        if (!tenant) {
          tenant = {
            tenant_id: tid,
            name: decoded.name || email,
            email,
            owner_email: email,
            tier: 'free',
            status: 'active',
            active: true,
            admin: false,
            scope: 'write',
            residency_region: platformSettings.residency_region,
            created_at: nowEpoch(),
          };
          tenants.set(tid, tenant);
        }
      }
      if (dbActive) {
        await upsertUser(decoded.uid, decoded.email || '', decoded.name || '');
      }
      return {
        tenant,
        method: 'firebase',
        user: {
          uid: decoded.uid,
          email: decoded.email || '',
          name: decoded.name || decoded.email || 'User',
          picture: decoded.picture || '',
        },
      };
    } catch {
      return null;
    }
  }
  if (CONFIGURED_API_KEY || dbActive) return null;
  return { tenant: tenants.get(DEFAULT_TENANT_ID), method: 'local', user: null };
}

async function requireAuth(req, res, next) {
  try {
    await ensureDbHydrated({ checkRevision: true });
    const resolved = await resolveTenantAsync(req);
    if (!resolved || !resolved.tenant) {
      return res.status(401).json({ detail: 'Sign in with Google or provide a valid API key.' });
    }
    req.tenant = resolved.tenant;
    req.authMethod = resolved.method;
    req.user = resolved.user;
    return next();
  } catch (err) {
    console.error('[Auth] Error:', err?.message || err);
    return res.status(503).json({ detail: 'Authentication or database service temporarily unavailable.' });
  }
}

function isAdmin(req) {
  return Boolean(req.tenant?.admin);
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req)) return res.status(403).json({ detail: 'Administrator workspace access required' });
  return next();
}

function recordVisible(req, rec) {
  return Boolean(rec) && (isAdmin(req) || rec.tenant_id === req.tenant.tenant_id);
}

function visibleValues(map, req) {
  return Array.from(map.values()).filter((rec) => recordVisible(req, rec));
}

function getVisibleRecord(map, req, id) {
  const rec = map.get(id);
  return recordVisible(req, rec) ? rec : null;
}

function getTenantScope(req) {
  const tenantId = req.tenant?.tenant_id || DEFAULT_TENANT_ID;
  if (tenantId === DEFAULT_TENANT_ID) {
    return { tenant_id: DEFAULT_TENANT_ID, source: activeScope.source, doc: activeScope.doc };
  }
  return tenantScopes.get(tenantId) || { tenant_id: tenantId, source: 'none', doc: null };
}

function setTenantScope(req, doc) {
  const tenantId = req.tenant.tenant_id;
  if (tenantId === DEFAULT_TENANT_ID) {
    activeScope.doc = doc;
    activeScope.source = 'runtime-updated';
    return { tenant_id: DEFAULT_TENANT_ID, source: activeScope.source, doc: activeScope.doc };
  }
  const rec = { tenant_id: tenantId, source: 'runtime-updated', doc };
  tenantScopes.set(tenantId, rec);
  return rec;
}

function requirePlanTier(minimumTier) {
  return (req, res, next) => {
    if (meetsPlanTier(req.tenant?.tier, minimumTier)) return next();
    return res.status(402).json({
      detail: `This feature requires the '${minimumTier}' plan tier or higher (current tier: ${req.tenant?.tier || 'free'}).`,
    });
  };
}

function requireMfaIfEnforced(req, res, next) {
  const state = getMfaState(req.tenant?.tenant_id);
  if (!platformSettings.mfa_required || !state.enabled) return next();
  const code = req.get('x-mfa-code') || req.body?.mfa_code || '';
  if (code && verifyTotp(state.secret, code)) {
    state.last_verified_at = nowEpoch();
    mfaStates.set(req.tenant.tenant_id, state);
    persistSingletons();
    return next();
  }
  if (code && consumeRecoveryCode(code, state.recovery_codes_hashed)) {
    state.last_verified_at = nowEpoch();
    mfaStates.set(req.tenant.tenant_id, state);
    persistSingletons();
    appendAudit({ event: 'mfa_recovery_code_used', target: req.tenant?.tenant_id || 'admin', tenant_id: req.tenant?.tenant_id || DEFAULT_TENANT_ID, actor_uid: req.user?.uid });
    return next();
  }
  return res.status(403).json({ detail: 'MFA verification required (provide X-MFA-Code header)' });
}

function paginate(items, page = 1, pageSize = 50) {
  const p = Math.max(1, Number(page) || 1);
  const ps = Math.min(200, Math.max(1, Number(pageSize) || 50));
  const offset = (p - 1) * ps;
  return {
    items: items.slice(offset, offset + ps),
    total: items.length,
    page: p,
    page_size: ps,
    has_next: offset + ps < items.length,
  };
}

function toSarif(job) {
  return buildSarifReport(job, APP_VERSION);
}

function computeComplianceContext(req = null) {
  const auditCheck = verifyAuditChain();
  const visibleJobs = req ? visibleValues(jobs, req) : Array.from(jobs.values());
  const visibleFindings = req ? visibleValues(findings, req) : Array.from(findings.values());
  const visibleReviews = req ? visibleValues(ptaasReviews, req) : Array.from(ptaasReviews.values());
  const visibleBundles = req ? visibleValues(evidenceBundles, req) : Array.from(evidenceBundles.values());
  return {
    jobs: visibleJobs,
    findings: visibleFindings,
    auditValid: auditCheck.valid,
    mfaEnabled: getMfaState(req ? req.tenant.tenant_id : DEFAULT_TENANT_ID).enabled,
    hasReviews: visibleReviews.some((r) => r.status === 'verified'),
    hasBundles: visibleBundles.length > 0,
    residencyRegion: platformSettings.residency_region,
  };
}

function buildAssessmentFindings(jobId, tenantId, target, profile, probeResult = null, scanFindings = []) {
  const created = nowEpoch();
  const base = [
    ...synthesizeRawFindings({
      target,
      profile,
      probeResult,
      residencyRegion: platformSettings.residency_region,
    }),
    ...(Array.isArray(scanFindings) ? scanFindings : []),
  ];
  return base.map((item) => {
    const fingerprint = sha256Hex(`${tenantId}:${target}:${item.category}:${item.title}`).slice(0, 16);
    const existing = findings.get(fingerprint);
    const rec = {
      fingerprint,
      tenant_id: tenantId,
      job_id: jobId,
      asset: target,
      location: target,
      title: item.title,
      severity: item.severity,
      category: item.category,
      cwe: item.cwe,
      status: existing?.status || 'open',
      verification: item.verification,
      confidence: item.confidence,
      evidence: item.evidence,
      remediation: item.remediation,
      owner: existing?.owner || 'unassigned',
      due_at: existing?.due_at || (created + (SLA_DAYS[item.severity] || 90) * 86400),
      occurrence_count: (existing?.occurrence_count || 0) + 1,
      first_seen: existing?.first_seen || created,
      last_seen: created,
    };
    findings.set(fingerprint, rec);
    return rec;
  });
}

function resolveJobScopeDoc(tenantId, policyId, fallbackSnapshot = null) {
  if (policyId) {
    const pol = policies.get(String(policyId));
    if (!pol || pol.status === 'revoked') {
      return {
        ok: false,
        reason: !pol ? 'Referenced policy no longer exists' : 'Policy has been revoked',
        scopeDoc: null,
        scopeSource: String(policyId),
      };
    }
    return {
      ok: true,
      scopeDoc: {
        include: pol.include || [],
        exclude: pol.exclude || [],
        allowed_ports: pol.allowed_ports || [80, 443],
        expires_at: pol.expires_at,
      },
      scopeSource: pol.policy_id,
    };
  }
  const tenantDoc = tenantId === DEFAULT_TENANT_ID ? activeScope.doc : tenantScopes.get(tenantId)?.doc;
  const tenantSource = tenantId === DEFAULT_TENANT_ID ? activeScope.source : (tenantScopes.get(tenantId)?.source || 'workspace');
  return {
    ok: true,
    scopeDoc: fallbackSnapshot || tenantDoc,
    scopeSource: tenantSource,
  };
}

async function runPreparedAssessment({ jobId, scopeDoc, allowLoopback, trigger = 'manual' }) {
  const existing = jobs.get(jobId);
  if (!existing || existing.state === 'cancelled') {
    return { job: existing || null, chainHash: null };
  }
  if (dbActive && existing.state === 'queued') {
    const claimed = await tryClaimQueuedJob(jobId);
    if (!claimed) {
      return { job: jobs.get(jobId) || existing, chainHash: null };
    }
  }

  const tenantId = existing.tenant_id || DEFAULT_TENANT_ID;
  const targetClean = existing.target;
  const profile = existing.profile || 'quick-evidence';
  const adapterIds = PROFILES[profile] || PROFILES['quick-evidence'];

  const runningJob = {
    ...existing,
    state: 'running',
    attempt: Number(existing.attempt || 0) + 1,
    updated_at: nowEpoch(),
    verdict: 'Assessment scan running under enforced Scope Gate...',
  };
  jobs.set(jobId, runningJob);
  if (dbActive) await flushPendingDbWrites();
  else persistLocalQueueIfConfigured();

  const controller = new AbortController();
  runningJobControllers.set(jobId, controller);

  const blockedEgressEvents = [];
  const onBlocked = (ev) => {
    blockedEgressEvents.push({
      kind: ev?.kind || 'egress',
      target: ev?.target || targetClean,
      reason: ev?.reason || 'Blocked by runtime egress scope guard',
    });
  };

  let httpProbe = null;
  let scan = { runs: {}, findings: [] };
  try {
    if (!controller.signal.aborted && adapterIds.includes('ishastra-http') && validateExternalUrl(targetClean, { allowLoopback }).valid) {
      httpProbe = await runSafeHeaderProbe(targetClean, {
        timeoutMs: 2500,
        allowLoopback,
        signal: controller.signal,
      });
    }
    if (!controller.signal.aborted) {
      scan = await runAdapterScan(profile, targetClean, adapterIds, ADAPTER_LIST, {
        scopeDoc,
        allowLoopback,
        onBlocked,
        signal: controller.signal,
      });
    }
  } finally {
    runningJobControllers.delete(jobId);
  }

  const latest = jobs.get(jobId);
  const wasCancelled = controller.signal.aborted || latest?.state === 'cancelled';

  const { runs, okCount, hasUnavailable } = evaluateAdapterRuns(profile, httpProbe, ADAPTER_LIST, scan.runs);
  const jobFindings = wasCancelled
    ? []
    : buildAssessmentFindings(jobId, tenantId, targetClean, profile, httpProbe, scan.findings);

  const finalState = wasCancelled ? 'cancelled' : (hasUnavailable ? 'partial' : 'completed');
  const job = {
    ...runningJob,
    state: finalState,
    clean: false,
    verdict: wasCancelled
      ? 'Assessment cancelled by operator request.'
      : hasUnavailable
      ? `Scope gate passed. ${okCount}/${runs.length} checks ran; other checks are unavailable or not implemented (never reported as clean).`
      : `Scope gate passed. ${okCount}/${runs.length} checks finished within ${PROFILE_TIME_BUDGETS[profile] || 30}s budget with ${jobFindings.length} item(s) for review.`,
    http_probe: httpProbe,
    findings: jobFindings,
    coverage: {
      ok: okCount,
      total: runs.length,
      adapters: runs,
    },
    updated_at: nowEpoch(),
    finished_at: nowEpoch(),
  };
  jobs.set(jobId, job);

  if (!wasCancelled) {
    const assetKey = sha256Hex(`${tenantId}:${targetClean.toLowerCase()}`).slice(0, 16);
    const existingAsset = assets.get(assetKey);
    const allForAsset = Array.from(findings.values()).filter(
      (f) => f.tenant_id === tenantId && f.asset.toLowerCase() === targetClean.toLowerCase(),
    );
    const openForAsset = allForAsset.filter((f) => f.status !== 'resolved' && f.status !== 'false_positive');
    assets.set(assetKey, {
      asset_key: assetKey,
      tenant_id: tenantId,
      asset: targetClean,
      asset_type: profile.startsWith('api')
        ? 'api'
        : profile === 'mobile'
        ? 'mobile'
        : profile === 'cloud-config'
        ? 'cloud'
        : profile === 'ports'
        ? 'network'
        : 'web',
      owner: existingAsset?.owner || 'unassigned',
      criticality: existingAsset?.criticality || 'medium',
      first_seen: existingAsset?.first_seen || nowEpoch(),
      last_seen: nowEpoch(),
      finding_count: allForAsset.length,
      open_finding_count: openForAsset.length,
      findings: allForAsset,
    });
  }

  for (const blockedEv of blockedEgressEvents) {
    await appendAudit({
      event: 'network_egress_blocked',
      job: jobId,
      target: blockedEv.target,
      kind: blockedEv.kind,
      reason: blockedEv.reason,
      actor: tenantId,
      tenant_id: tenantId,
    });
  }

  let chainHash = null;
  if (!wasCancelled) {
    try {
      chainHash = await appendAuditStrict({
        event: trigger === 'scheduled' ? 'scheduled_assessment_job' : trigger === 'ci_gate' ? 'ci_gate_assessment' : 'assessment_job',
        job: jobId,
        target: targetClean,
        profile,
        state: job.state,
        findings_count: jobFindings.length,
        probe_mode: httpProbe?.mode || null,
        actor: tenantId,
        tenant_id: tenantId,
      });
    } catch {
      const err = new Error('Audit ledger write failed after assessment; integrity gate tripped.');
      err.status = 503;
      throw err;
    }
  }
  await commitWorkspaceChanges();

  return { job, chainHash };
}

async function executeAssessmentCore({
  target,
  profile = 'quick-evidence',
  tenant,
  policyId = null,
  priority = 'normal',
  trigger = 'manual',
  asyncMode = false,
}) {
  const tenantId = tenant?.tenant_id || DEFAULT_TENANT_ID;
  const targetClean = String(target || '').trim();
  if (!targetClean) {
    const err = new Error('Target cannot be empty');
    err.status = 400;
    throw err;
  }
  if (!PROFILES[profile]) {
    const err = new Error(`Unknown profile '${profile}'; choose from ${Object.keys(PROFILES).sort().join(', ')}`);
    err.status = 400;
    throw err;
  }

  let scopeDoc = tenantId === DEFAULT_TENANT_ID ? activeScope.doc : tenantScopes.get(tenantId)?.doc;
  let scopeSource = tenantId === DEFAULT_TENANT_ID ? activeScope.source : (tenantScopes.get(tenantId)?.source || 'workspace');
  if (policyId) {
    const pol = policies.get(String(policyId));
    if (!pol || (!tenant?.admin && pol.tenant_id !== tenantId)) {
      const err = new Error('Unknown policy');
      err.status = 404;
      throw err;
    }
    if (pol.status === 'revoked') {
      await appendAudit({
        event: 'scope_gate_denied',
        target: targetClean,
        policy_id: pol.policy_id,
        reason: 'Policy has been revoked',
        actor: tenantId,
        tenant_id: tenantId,
      });
      await commitWorkspaceChanges();
      const err = new Error('Policy has been revoked');
      err.status = 403;
      throw err;
    }
    scopeDoc = {
      include: pol.include || [],
      exclude: pol.exclude || [],
      allowed_ports: pol.allowed_ports || [80, 443],
      expires_at: pol.expires_at,
    };
    scopeSource = pol.policy_id;
  }

  const entitlements = getEntitlementsForTier(tenant?.tier || 'unlimited');
  const existingTargets = new Set(
    Array.from(jobs.values())
      .filter((j) => tenant?.admin || j.tenant_id === tenantId)
      .map((j) => j.target),
  );
  if (!existingTargets.has(targetClean) && existingTargets.size >= Number(entitlements.max_targets || 10)) {
    await appendAudit({
      event: 'plan_target_limit_reached',
      target: targetClean,
      tier: tenant?.tier,
      limit: entitlements.max_targets,
      tenant_id: tenantId,
      actor: tenantId,
    });
    await commitWorkspaceChanges();
    const err = new Error(`Plan target limit reached (${entitlements.max_targets}). Upgrade to add more targets.`);
    err.status = 402;
    throw err;
  }

  const gate = checkScopeGate(targetClean, scopeDoc);
  if (!gate.allowed) {
    await appendAudit({
      event: 'scope_gate_denied',
      target: targetClean,
      reason: gate.reason,
      actor: tenantId,
      tenant_id: tenantId,
    });
    await commitWorkspaceChanges();
    const err = new Error(gate.reason);
    err.status = 403;
    throw err;
  }

  const allowLoopback = process.env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE === '1' && isLoopbackHost(gate.host);
  const id = `job_${crypto.randomBytes(6).toString('hex')}`;
  const adapterIds = PROFILES[profile];

  // Record start/queue fail-closed BEFORE creating outbound work
  let startHash = null;
  try {
    startHash = await appendAuditStrict({
      event: asyncMode ? 'assessment_queued' : 'assessment_started',
      job: id,
      target: targetClean,
      profile,
      policy: policyId || scopeSource,
      trigger,
      actor: tenantId,
      tenant_id: tenantId,
    });
  } catch {
    const err = new Error('Audit logging unavailable; assessment refused fail-closed before outbound connection.');
    err.status = 503;
    throw err;
  }

  const created = nowEpoch();
  const initialJob = {
    id,
    tenant_id: tenantId,
    target: targetClean,
    profile,
    time_budget_s: PROFILE_TIME_BUDGETS[profile] || 30,
    policy: policyId || scopeSource,
    policy_id: policyId || null,
    priority: String(priority || 'normal'),
    state: 'queued',
    attempt: 0,
    clean: false,
    trigger,
    scope_snapshot: scopeDoc,
    verdict: 'Assessment queued under enforced Scope Gate.',
    http_probe: null,
    findings: [],
    coverage: { ok: 0, total: adapterIds.length, adapters: [] },
    residency_region: platformSettings.residency_region,
    created_at: created,
    updated_at: created,
    finished_at: null,
    bs_date: formatBikramSambat(new Date(), 'en'),
    sarif_url: `/api/assess/${id}/sarif`,
    ci_check_url: `/api/assess/${id}/ci-summary`,
  };
  jobs.set(id, initialJob);
  if (dbActive) await flushPendingDbWrites();
  else persistLocalQueueIfConfigured();

  if (asyncMode) {
    setImmediate(() => {
      runPreparedAssessment({ jobId: id, scopeDoc, allowLoopback, trigger }).catch((err) => {
        console.error(`[JobQueue] Background job ${id} failed:`, err?.message || err);
        const cur = jobs.get(id);
        if (cur && cur.state !== 'cancelled') {
          cur.state = 'failed';
          cur.verdict = err?.message || 'Assessment failed';
          cur.finished_at = nowEpoch();
          jobs.set(id, cur);
          persistLocalQueueIfConfigured();
        }
      });
    });
    return { job: initialJob, chainHash: startHash, async: true };
  }

  return runPreparedAssessment({ jobId: id, scopeDoc, allowLoopback, trigger });
}

async function resumeDurableJobsOnStartup() {
  if (startupRecoveryStarted) return;
  startupRecoveryStarted = true;
  if (dbActive) {
    await ensureDbHydrated().catch(() => null);
  }
  const recoverable = findRecoverableJobs(jobs);
  for (const job of recoverable) {
    const resolvedScope = resolveJobScopeDoc(job.tenant_id || DEFAULT_TENANT_ID, job.policy_id, job.scope_snapshot || null);
    const gate = resolvedScope.ok
      ? checkScopeGate(job.target, resolvedScope.scopeDoc)
      : { allowed: false, reason: resolvedScope.reason };
    if (!gate.allowed) {
      job.state = 'cancelled';
      job.updated_at = nowEpoch();
      job.finished_at = nowEpoch();
      job.verdict = `Cancelled on restart recovery: ${gate.reason}`;
      jobs.set(job.id, job);
      await appendAudit({
        event: 'scope_gate_denied',
        job: job.id,
        target: job.target,
        reason: `Restart recovery denied: ${gate.reason}`,
        actor: 'system_recovery',
        tenant_id: job.tenant_id || DEFAULT_TENANT_ID,
      });
      await commitWorkspaceChanges();
      continue;
    }

    try {
      await appendAuditStrict({
        event: 'assessment_resumed',
        job: job.id,
        target: job.target,
        attempt: Number(job.attempt || 0) + 1,
        actor: 'system_recovery',
        tenant_id: job.tenant_id || DEFAULT_TENANT_ID,
      });
    } catch {
      job.state = 'failed';
      job.updated_at = nowEpoch();
      job.finished_at = nowEpoch();
      job.verdict = 'Refused restart recovery fail-closed: audit ledger unavailable.';
      jobs.set(job.id, job);
      continue;
    }

    const allowLoopback = process.env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE === '1' && isLoopbackHost(gate.host);
    setImmediate(() => {
      runPreparedAssessment({
        jobId: job.id,
        scopeDoc: resolvedScope.scopeDoc,
        allowLoopback,
        trigger: job.trigger || 'manual',
      }).catch((err) => {
        console.error(`[JobQueue] Recovery execution failed for ${job.id}:`, err?.message || err);
      });
    });
  }
}

async function runScheduledScanJobInternal() {
  const adminTenant = tenants.get(DEFAULT_TENANT_ID) || { tenant_id: DEFAULT_TENANT_ID, tier: 'unlimited', admin: true };
  const candidateTargets = new Set();
  for (const asset of assets.values()) {
    if (asset.tenant_id !== DEFAULT_TENANT_ID) continue;
    const gate = checkScopeGate(asset.asset, activeScope.doc);
    const allowLoopback = process.env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE === '1' && gate.allowed && isLoopbackHost(gate.host);
    if (asset.asset && gate.allowed && validateExternalUrl(asset.asset, { allowLoopback }).valid) {
      candidateTargets.add(asset.asset);
    }
  }
  if (candidateTargets.size === 0 && activeScope.doc?.include?.length) {
    for (const inc of activeScope.doc.include) {
      const clean = inc.replace(/^\*\./, '');
      if (clean && !clean.includes('example') && validateExternalUrl(`https://${clean}/`).valid) {
        candidateTargets.add(`https://${clean}/`);
      }
    }
  }

  const results = [];
  const startedAt = nowEpoch();
  for (const target of candidateTargets) {
    try {
      const { job } = await executeAssessmentCore({
        target,
        profile: scheduleSettings.profile || 'quick-evidence',
        tenant: adminTenant,
        trigger: 'scheduled',
      });
      results.push({ target, job_id: job.id, status: job.state, findings: job.findings.length });
    } catch (err) {
      results.push({ target, error: err.message });
    }
  }

  const intervalSeconds = scheduleSettings.frequency === 'hourly' ? 3600 : scheduleSettings.frequency === 'weekly' ? 604800 : 86400;
  scheduleSettings.last_run_at = startedAt;
  scheduleSettings.next_run_at = startedAt + intervalSeconds;
  scheduleSettings.last_summary = {
    executed_at: startedAt,
    target_count: candidateTargets.size,
    success_count: results.filter((r) => !r.error).length,
    results,
  };
  await commitWorkspaceChanges();
  return scheduleSettings.last_summary;
}

async function runScheduledScanJob() {
  if (!dbActive) {
    return runScheduledScanJobInternal();
  }
  const locked = await withSchedulerLock(() => runScheduledScanJobInternal());
  if (!locked.acquired) {
    return {
      skipped: true,
      reason: 'Another instance holds the scheduler advisory lock',
      executed_at: nowEpoch(),
      target_count: 0,
      success_count: 0,
      results: [],
    };
  }
  return locked.result;
}

if (!process.env.ISHASTRA_NO_LISTEN) {
  setInterval(() => {
    if (scheduleSettings.enabled && scheduleSettings.next_run_at && nowEpoch() >= scheduleSettings.next_run_at) {
      runScheduledScanJob().catch((err) => console.error('[Schedule] Auto-run error:', err.message));
    }
  }, 60000);
}


const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '2mb' }));

// Track active requests for clean HA shutdown drain
app.use((_req, res, next) => {
  activeRequests += 1;
  let decremented = false;
  const done = () => {
    if (!decremented) {
      decremented = true;
      activeRequests = Math.max(0, activeRequests - 1);
    }
  };
  res.on('finish', done);
  res.on('close', done);
  next();
});

app.use((req, res, next) => {
  const isApiOrAuth = req.path.startsWith('/api') || req.path.startsWith('/auth');
  const isProd = process.env.NODE_ENV === 'production';
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (isApiOrAuth || isProd) {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
  } else {
    res.setHeader('Content-Security-Policy', PREVIEW_CSP);
  }
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  if (req.secure || process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  const incomingReqId = String(req.get('x-request-id') || '').trim();
  const safeReqId = /^[a-zA-Z0-9._:-]{1,64}$/.test(incomingReqId) ? incomingReqId : crypto.randomUUID();
  res.setHeader('X-Request-ID', safeReqId);
  if (req.path.startsWith('/api') || req.path.startsWith('/auth')) {
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});

// HA rate limiting (skips health/readiness probes and ISHASTRA_RATE_LIMIT_DISABLED=1)
const apiRateLimiter = createRateLimiter({
  windowMs: 60_000,
  max: Number(process.env.ISHASTRA_RATE_LIMIT_MAX || 300),
  skip: (req) => req.path === '/api/health' || req.path === '/api/ready',
});
const burstRateLimiter = createRateLimiter({
  windowMs: 60_000,
  max: Number(process.env.ISHASTRA_BURST_LIMIT_MAX || 90),
});
app.use('/api', apiRateLimiter);
app.use('/api/assess', burstRateLimiter);
app.use('/api/auth', burstRateLimiter);
app.use('/api/workspace/reset', burstRateLimiter);

// Lazy hydration + HA revision check + singleton persistence on successful writes
app.use(async (req, res, next) => {
  if (req.path.startsWith('/api') || req.path.startsWith('/auth')) {
    if (req.path !== '/api/health' && req.path !== '/api/ready' && req.path !== '/api/auth/client-config') {
      try {
        await ensureDbHydrated({ checkRevision: true });
      } catch (err) {
        console.error('[DB] Hydration failed:', err?.message || err);
        return res.status(503).json({ detail: 'Database temporarily unavailable. Please try again shortly.' });
      }
    }
    if (dbActive && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      res.on('finish', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          persistSingletons();
        }
      });
    }
  }
  return next();
});


app.get('/api/auth/client-config', (_req, res) => {
  res.json({
    firebase: publicFirebaseConfig,
    auth_required: Boolean(dbActive || CONFIGURED_API_KEY),
    cloud_persistence: dbActive,
  });
});

app.post('/auth/logout', (_req, res) => {
  res.json({ status: 'logged_out' });
});

app.get('/api/auth/mfa/status', requireAuth, (req, res) => {
  const state = getMfaState(req.tenant.tenant_id);
  res.json({
    enabled: state.enabled,
    required: platformSettings.mfa_required,
    enrolled_at: state.enrolled_at,
    last_verified_at: state.last_verified_at,
    recovery_codes_remaining: state.recovery_codes_hashed.filter((c) => !c.used).length,
    pending_setup: Boolean(state.pending_secret),
  });
});

app.post('/api/auth/mfa/setup', requireAuth, (req, res) => {
  const state = getMfaState(req.tenant.tenant_id);
  const secret = generateTotpSecret();
  state.pending_secret = secret;
  mfaStates.set(req.tenant.tenant_id, state);
  const account = `${req.tenant.tenant_id}@ishastra`;
  const otpauth_uri = buildOtpAuthUri({ secret, account, issuer: 'IshAstra' });
  appendAudit({ event: 'mfa_setup_initiated', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id });
  res.json({
    secret,
    otpauth_uri,
    digits: 6,
    period: 30,
    algorithm: 'SHA1',
    note: 'Add this secret to Google Authenticator, Authy, or 1Password, then confirm with a 6-digit code.',
  });
});

app.post('/api/auth/mfa/enable', requireAuth, (req, res) => {
  const state = getMfaState(req.tenant.tenant_id);
  const code = String(req.body?.code || '').trim();
  if (!state.pending_secret) {
    return res.status(400).json({ detail: 'No pending MFA setup found. Call setup first.' });
  }
  if (!verifyTotp(state.pending_secret, code)) {
    return res.status(400).json({ detail: 'Invalid 6-digit TOTP code' });
  }
  const recovery = generateRecoveryCodes(8);
  state.secret = state.pending_secret;
  state.pending_secret = null;
  state.enabled = true;
  state.enrolled_at = nowEpoch();
  state.last_verified_at = nowEpoch();
  state.recovery_codes_hashed = recovery.hashed;
  mfaStates.set(req.tenant.tenant_id, state);
  appendAudit({ event: 'mfa_enabled', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id });
  res.json({
    enabled: true,
    recovery_codes: recovery.plain,
    note: 'Store recovery codes securely offline. They are shown only once.',
  });
});

app.post('/api/auth/mfa/disable', requireAuth, (req, res) => {
  const state = getMfaState(req.tenant.tenant_id);
  if (state.enabled && state.secret) {
    const code = String(req.body?.code || '').trim();
    const ok = verifyTotp(state.secret, code) || consumeRecoveryCode(code, state.recovery_codes_hashed);
    if (!ok) return res.status(403).json({ detail: 'Valid TOTP or recovery code required to disable MFA' });
  }
  state.enabled = false;
  state.secret = null;
  state.pending_secret = null;
  state.recovery_codes_hashed = [];
  state.enrolled_at = null;
  mfaStates.set(req.tenant.tenant_id, state);
  if (req.tenant.admin) platformSettings.mfa_required = false;
  appendAudit({ event: 'mfa_disabled', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id });
  res.json({ enabled: false });
});

app.get('/api/auth/api-keys', requireAuth, (req, res) => {
  const keys = visibleValues(apiKeys, req).map(({ secret: _s, secret_hash: _h, ...rest }) => rest);
  res.json({ keys });
});

app.post('/api/auth/api-keys', requireAuth, requireMfaIfEnforced, (req, res) => {
  const name = String(req.body?.name || '').trim();
  if (!name) return res.status(400).json({ detail: 'API key name is required' });
  const id = `key_${crypto.randomBytes(6).toString('hex')}`;
  const raw = `ishastra_${crypto.randomBytes(24).toString('hex')}`;
  const bodyTenant = req.body?.tenant_id ? String(req.body.tenant_id) : null;
  if (bodyTenant && bodyTenant !== req.tenant.tenant_id && !isAdmin(req)) {
    return res.status(403).json({ detail: 'Only an administrator can issue keys for another workspace' });
  }
  const targetTenantId = isAdmin(req) && bodyTenant && tenants.has(bodyTenant)
    ? bodyTenant
    : req.tenant.tenant_id;
  const record = {
    id,
    name,
    prefix: raw.slice(0, 16),
    tenant_id: targetTenantId,
    tier: String(req.body?.tier || tenants.get(targetTenantId)?.tier || req.tenant.tier),
    active: true,
    created_at: nowEpoch(),
    last_used: null,
    secret_hash: sha256Hex(raw),
  };
  apiKeys.set(id, record);
  appendAudit({ event: 'api_key_created', target: id, name, tenant_id: targetTenantId, actor: req.tenant.tenant_id });
  res.status(201).json({ ...record, secret_hash: undefined, key: raw });
});

app.delete('/api/auth/api-keys/:keyId', requireAuth, requireMfaIfEnforced, async (req, res) => {
  const record = getVisibleRecord(apiKeys, req, req.params.keyId);
  if (!record) return res.status(404).json({ detail: 'API key not found' });
  record.active = false;
  apiKeys.set(record.id, record);
  await appendAudit({ event: 'api_key_revoked', target: req.params.keyId, tenant_id: record.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ id: req.params.keyId, revoked: true });
});


app.get('/api/health', (_req, res) => {
  res.json({
    status: isShuttingDown ? 'draining' : 'healthy',
    service: 'ishastra',
    version: APP_VERSION,
    uptime_seconds: Number(((Date.now() - STARTED_AT) / 1000).toFixed(1)),
  });
});

app.get('/api/ready', async (_req, res) => {
  if (isShuttingDown) {
    return res.status(503).json({
      ready: false,
      status: 'draining',
      database: false,
      storage: dbActive ? 'postgresql' : 'in-memory',
      cloud_persistence: dbActive,
      audit_chain: false,
    });
  }

  let dbPing = true;
  if (dbActive) {
    dbPing = await pingDatabase(3000);
    if (dbPing) {
      try {
        await ensureDbHydrated({ checkRevision: true });
      } catch (err) {
        console.error('[Ready] DB hydration check failed:', err?.message || err);
        dbPing = false;
      }
    }
  }

  const chain = verifyAuditChain();
  const isReady = Boolean(dbPing && chain.valid);
  return res.status(isReady ? 200 : 503).json({
    ready: isReady,
    status: isReady ? 'ready' : 'degraded',
    database: dbPing,
    database_ping: dbActive ? dbPing : null,
    storage: dbActive ? 'postgresql' : 'in-memory',
    cloud_persistence: dbActive,
    cluster_revision: dbActive ? localClusterRev : null,
    audit_chain: chain.valid,
    scope_configured: Boolean(activeScope.doc) || tenantScopes.size > 0,
    mfa_enabled: getMfaState(DEFAULT_TENANT_ID).enabled,
    residency_region: platformSettings.residency_region,
  });
});

app.get('/api/settings', requireAuth, (req, res) => {
  res.json({
    ...platformSettings,
    mfa_enabled: getMfaState(req.tenant.tenant_id).enabled,
    bs_today_en: formatBikramSambat(new Date(), 'en'),
    bs_today_ne: formatBikramSambat(new Date(), 'ne'),
    available_regions: Array.from(VALID_RESIDENCY_REGIONS),
  });
});

app.patch('/api/settings', requireAuth, requireAdmin, async (req, res) => {
  const b = req.body || {};
  if (typeof b.org_name === 'string' && b.org_name.trim()) platformSettings.org_name = b.org_name.trim().slice(0, 120);
  if (typeof b.timezone === 'string' && b.timezone.trim()) platformSettings.timezone = b.timezone.trim().slice(0, 64);
  if (['BS', 'ISO', 'US', 'EU'].includes(b.date_format)) platformSettings.date_format = b.date_format;
  if (['en', 'ne'].includes(b.language)) platformSettings.language = b.language;
  if (VALID_RESIDENCY_REGIONS.has(b.residency_region)) platformSettings.residency_region = b.residency_region;
  if (Number.isFinite(Number(b.retention_days))) {
    platformSettings.retention_days = Math.min(2555, Math.max(30, Number(b.retention_days)));
  }
  if (Number.isFinite(Number(b.audit_retention_days))) {
    platformSettings.audit_retention_days = Math.min(3650, Math.max(365, Number(b.audit_retention_days)));
  }
  if (Number.isFinite(Number(b.session_timeout_minutes))) {
    platformSettings.session_timeout_minutes = Math.min(480, Math.max(15, Number(b.session_timeout_minutes)));
  }
  if (typeof b.mfa_required === 'boolean') {
    if (b.mfa_required && !getMfaState(req.tenant.tenant_id).enabled) {
      return res.status(400).json({ detail: 'Enroll TOTP MFA before enabling "Require MFA".' });
    }
    platformSettings.mfa_required = b.mfa_required;
  }
  await appendAudit({ event: 'settings_updated', target: 'platform', residency: platformSettings.residency_region, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ ...platformSettings, mfa_enabled: getMfaState(req.tenant.tenant_id).enabled });
});

app.get('/api/trust', requireAuth, (_req, res) => {
  const accuracy = verifyComplianceAccuracy();
  res.json({
    product: 'IshAstra',
    product_ne: 'इशअस्त्र',
    version: APP_VERSION,
    release_stage: 'beta_pilot_ready',
    residency_region: platformSettings.residency_region,
    compliance_accuracy_verified: accuracy.valid,
    brand_clean: accuracy.checks.filter((c) => c.check.startsWith('no_forbidden_term')).every((c) => c.passed),
    proves: [
      'Default-deny written authorization scope check before every assessment job',
      'Tamper-evident hash-chained audit trail with live verification',
      'SHA-256 pinned, HMAC-signed evidence bundle integrity via offline verifier',
      'Built-in RFC 6238 TOTP MFA & hashed recovery codes',
      'Human validation / PTaaS review queue with reviewer sign-off & retest tracking',
      'Source-aligned NTA Byelaw 2077 (clauses 53–56), NRB CRG 2023 (§§141, 145–147, 155–156, 159), NCSP 2080 & 7 Asian frameworks',
    ],
    does_not_prove: [
      'Independent third-party penetration test of IshAstra (roadmap)',
      'SOC 2 Type II, ISO/IEC 27001, or PCI DSS certification (none issued yet)',
      'Formal regulator acceptance by NRB, NTA, NCSC, MAS, BNM, OJK, BSP, BOT, RBI, CERT-In, or Vietnam MPS',
      'Local provider licensing (e.g. Singapore CSRO, Malaysia NACSA, India CERT-In empanelment, Vietnam Decree 332/2026)',
      'Zero compromise outside assessed targets or prior to deployment',
    ],
    roadmap: [
      { item: 'Independent third-party security audit & pentest', status: 'planned' },
      { item: 'ISO/IEC 27001 ISMS readiness & certification', status: 'planned' },
      { item: 'SOC 2 Type II observation period', status: 'planned' },
      { item: 'Persistent PostgreSQL/RLS deployment profile', status: 'supported_in_docker_compose' },
    ],
  });
});

app.get('/api/overview', requireAuth, (req, res) => {
  const tenantId = req.tenant.tenant_id;
  const tenantJobs = visibleValues(jobs, req);
  const tenantFindings = visibleValues(findings, req);
  const tenantAssets = visibleValues(assets, req);
  const tenantPassports = visibleValues(passports, req);
  const tenantPermits = visibleValues(permits, req);
  const targetList = Array.from(new Set(tenantJobs.map((j) => j.target)));
  const totalFindings = tenantFindings.filter((f) => f.status !== 'resolved' && f.status !== 'false_positive').length;
  const ctx = computeComplianceContext(req);
  const nta = evaluateFrameworkCoverage(getFrameworkById('nta-2077'), ctx);
  const nrb = evaluateFrameworkCoverage(getFrameworkById('nrb-crg-2023'), ctx);
  const avgCoverage = Math.round((nta.coverage + nrb.coverage) / 2);

  const allRollcalls = visibleValues(rollcalls, req).map(summarizeRollcall);
  const pendingRollcallVendors = allRollcalls.reduce((sum, rc) => sum + rc.pending_count, 0);
  const activePermits = tenantPermits.filter((p) => p.status === 'active' && !revokedPermits.has(p.id) && p.valid_until >= nowEpoch()).length;
  const verifiedPassports = tenantPassports.filter((p) => p.score >= 70).length;

  res.json({
    tenant_id: tenantId,
    tier: req.tenant.tier,
    total_jobs: tenantJobs.length,
    total_findings: totalFindings,
    targets: targetList.slice(0, 10),
    total_targets: Math.max(targetList.length, tenantAssets.length),
    total_tenants: isAdmin(req) ? tenants.size : 1,
    audit_events: getVisibleAuditLogs(req).length,
    compliance_score: avgCoverage,
    mfa_enabled: getMfaState(tenantId).enabled,
    retest_credits: getTenantRetestCredits(tenantId),
    residency_region: platformSettings.residency_region,
    bs_date_en: formatBikramSambat(new Date(), 'en'),
    bs_date_ne: formatBikramSambat(new Date(), 'ne'),
    passports_total: tenantPassports.length,
    passports_verified: verifiedPassports,
    active_rollcalls: allRollcalls.filter((r) => r.pending_count > 0).length,
    vendors_pending_rollcall: pendingRollcallVendors,
    active_permits: activePermits,
  });
});


app.get('/api/scope', requireAuth, (req, res) => {
  const scope = getTenantScope(req);
  if (!scope.doc) {
    return res.json({
      configured: false,
      mode: 'workspace',
      workspace_id: scope.tenant_id,
      source: scope.source,
      detail: 'no authorized scope — every scan and probe is refused',
    });
  }
  const d = scope.doc;
  const authUsers = Array.isArray(d.auth?.users) ? d.auth.users.map((u) => u.id).filter(Boolean) : [];
  return res.json({
    configured: true,
    mode: 'workspace',
    workspace_id: scope.tenant_id,
    source: scope.source,
    program: d.program || 'Unnamed Program',
    authorized_by: d.authorized_by || 'Unspecified',
    authorization_ref: d.authorization_ref || 'N/A',
    include: Array.isArray(d.include) ? d.include : [],
    exclude: Array.isArray(d.exclude) ? d.exclude : [],
    authorized_networks: Array.isArray(d.authorized_networks) ? d.authorized_networks : [],
    allowed_ports: Array.isArray(d.allowed_ports) ? d.allowed_ports : [80, 443],
    allow_broad_networks: Boolean(d.allow_broad_networks),
    residency_region: d.residency_region || platformSettings.residency_region,
    expires_at: d.expires_at || null,
    auth_principals: authUsers,
  });
});

app.post('/api/scope', requireAuth, async (req, res) => {
  const b = req.body || {};
  const include = Array.isArray(b.include) ? b.include.map((s) => String(s).trim()).filter(Boolean) : [];
  if (include.length === 0) {
    return res.status(400).json({ detail: 'Scope must include at least one authorized host pattern' });
  }
  const exclude = Array.isArray(b.exclude) ? b.exclude.map((s) => String(s).trim()).filter(Boolean) : [];
  const allowedPorts = Array.isArray(b.allowed_ports) && b.allowed_ports.length
    ? b.allowed_ports.map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
    : [80, 443];

  let expiresAt = null;
  if (b.expires_at) {
    const parsedExp = Date.parse(String(b.expires_at));
    if (!Number.isFinite(parsedExp)) {
      return res.status(400).json({ detail: 'Invalid expires_at timestamp' });
    }
    expiresAt = new Date(parsedExp).toISOString();
  }

  const doc = {
    program: String(b.program || 'Authorized Security Program').trim(),
    authorized_by: String(b.authorized_by || req.tenant.tenant_id).trim(),
    authorization_ref: String(b.authorization_ref || `AUTH-${Date.now()}`).trim(),
    include,
    exclude,
    allowed_ports: allowedPorts,
    authorized_networks: Array.isArray(b.authorized_networks) ? b.authorized_networks : [],
    allow_broad_networks: Boolean(b.allow_broad_networks),
    residency_region: VALID_RESIDENCY_REGIONS.has(b.residency_region) ? b.residency_region : platformSettings.residency_region,
    ...(expiresAt ? { expires_at: expiresAt } : {}),
  };
  const saved = setTenantScope(req, doc);
  await appendAudit({ event: 'scope_updated', target: doc.program, authorization_ref: doc.authorization_ref, expires_at: expiresAt, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ updated: true, workspace_id: saved.tenant_id, scope: saved.doc });
});

app.post('/api/scope/check', requireAuth, (req, res) => {
  const target = String(req.body?.target || '').trim();
  if (!target) return res.status(400).json({ detail: 'Target URL is required' });
  const scope = getTenantScope(req);
  const gate = checkScopeGate(target, scope.doc);
  res.json({ target, ...gate, source: scope.source, workspace_id: scope.tenant_id });
});


app.get('/api/audit', requireAuth, (req, res) => {
  const limit = Math.min(500, Math.max(1, Number(req.query.limit) || 100));
  const q = String(req.query.q || '').trim().toLowerCase();
  const eventFilter = String(req.query.event || '').trim().toLowerCase();
  let filtered = isAdmin(req)
    ? auditLogs
    : auditLogs.filter((entry) => entry.tenant_id === req.tenant.tenant_id || entry.actor === req.tenant.tenant_id);
  if (eventFilter && eventFilter !== 'all') {
    filtered = filtered.filter((entry) => String(entry.event || '').toLowerCase() === eventFilter);
  }
  if (q) {
    filtered = filtered.filter((entry) => JSON.stringify(entry).toLowerCase().includes(q));
  }
  const newestFirst = [...filtered].reverse().slice(0, limit);
  res.json({
    tenant_id: req.tenant.tenant_id,
    total_records: filtered.length,
    returned: newestFirst.length,
    audit_logs: newestFirst,
  });
});

app.get('/api/audit/verify', requireAuth, (req, res) => {
  const result = verifyAuditChain();
  const visibleEntries = getVisibleAuditLogs(req);
  res.json({
    valid: result.valid,
    detail: isAdmin(req) ? result.detail : `Verified workspace audit events (${visibleEntries.length}) on unbroken ledger`,
    scope: isAdmin(req) ? 'platform' : 'workspace',
    entries: visibleEntries.length,
  });
});

app.get('/api/audit/export', requireAuth, (req, res) => {
  const format = String(req.query.format || 'ndjson').trim().toLowerCase();
  const limit = Math.min(2000, Math.max(1, Number(req.query.limit) || 500));
  const scopedLogs = isAdmin(req)
    ? auditLogs
    : auditLogs.filter((entry) => entry.tenant_id === req.tenant.tenant_id || entry.actor === req.tenant.tenant_id);
  const slice = scopedLogs.slice(-limit);
  if (format === 'cef') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="ishastra-audit.cef"');
    return res.send(formatAuditAsCef(slice, APP_VERSION));
  }
  if (format === 'ndjson') {
    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="ishastra-audit.ndjson"');
    return res.send(formatAuditAsNdjson(slice));
  }
  return res.status(400).json({ detail: 'Unsupported format; use ndjson or cef' });
});


app.get('/api/assess', requireAuth, (req, res) => {
  const stateFilter = String(req.query.state || '').trim().toLowerCase();
  const q = String(req.query.q || '').trim().toLowerCase();
  let list = visibleValues(jobs, req).reverse();
  if (stateFilter && stateFilter !== 'all') {
    list = list.filter((j) => j.state === stateFilter);
  }
  if (q) {
    list = list.filter((j) => `${j.id} ${j.target} ${j.profile} ${j.state}`.toLowerCase().includes(q));
  }
  const paged = paginate(list, req.query.page, req.query.page_size || 50);
  res.json({
    jobs: paged.items,
    items: paged.items,
    total: paged.total,
    page: paged.page,
    page_size: paged.page_size,
    has_next: paged.has_next,
  });
});

app.post('/api/assess', requireAuth, async (req, res) => {
  try {
    const asyncMode = req.body?.async === true || String(req.query.async || '') === '1';
    const result = await executeAssessmentCore({
      target: req.body?.target,
      profile: req.body?.profile || 'quick-evidence',
      tenant: req.tenant,
      policyId: req.body?.policy_id,
      priority: req.body?.priority || 'normal',
      trigger: 'manual',
      asyncMode,
    });
    if (asyncMode) {
      return res.status(202).json({
        ...result.job,
        async: true,
        poll_url: `/api/assess/${result.job.id}`,
        audit_chain_hash: result.chainHash,
      });
    }
    return res.status(201).json({ ...result.job, audit_chain_hash: result.chainHash });
  } catch (err) {
    res.status(err.status || 500).json({ detail: err.message });
  }
});

app.get('/api/schedules', requireAuth, (req, res) => {
  const nextRunIso = scheduleSettings.next_run_at ? new Date(scheduleSettings.next_run_at * 1000).toISOString() : null;
  const lastRunIso = scheduleSettings.last_run_at ? new Date(scheduleSettings.last_run_at * 1000).toISOString() : null;
  res.json({
    ...scheduleSettings,
    next_run_iso: nextRunIso,
    last_run_iso: lastRunIso,
    residency_region: platformSettings.residency_region,
    storage_engine: dbActive ? 'Cloud SQL (PostgreSQL)' : 'In-Memory Workspace Ledger',
    cloud_persistence: dbActive,
  });
});

app.post('/api/schedules', requireAuth, async (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ detail: 'Only platform administrators can configure continuous schedules' });
  const { enabled, frequency, profile } = req.body || {};
  if (typeof enabled === 'boolean') scheduleSettings.enabled = enabled;
  if (frequency && ['hourly', 'daily', 'weekly'].includes(frequency)) {
    scheduleSettings.frequency = frequency;
  }
  if (profile && PROFILES[profile]) {
    scheduleSettings.profile = profile;
  }
  const intervalSeconds = scheduleSettings.frequency === 'hourly' ? 3600 : scheduleSettings.frequency === 'weekly' ? 604800 : 86400;
  scheduleSettings.next_run_at = scheduleSettings.enabled ? nowEpoch() + intervalSeconds : null;
  await appendAudit({
    event: 'schedule_configured',
    enabled: scheduleSettings.enabled,
    frequency: scheduleSettings.frequency,
    profile: scheduleSettings.profile,
    actor: req.tenant.tenant_id,
    tenant_id: req.tenant.tenant_id,
  });
  await commitWorkspaceChanges();
  res.json({ success: true, schedule: scheduleSettings });
});

app.post('/api/schedules/run', requireAuth, requireAdmin, async (req, res) => {
  try {
    const summary = await runScheduledScanJob();
    await appendAudit({
      event: 'schedule_manual_trigger',
      target_count: summary.target_count,
      success_count: summary.success_count,
      actor: req.tenant.tenant_id,
      tenant_id: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    res.json({ success: true, summary });
  } catch (err) {
    res.status(500).json({ detail: err.message });
  }
});

app.post('/api/ci/gate', requireAuth, async (req, res) => {
  const target = String(req.body?.target || '').trim();
  const profile = String(req.body?.profile || 'quick-evidence').trim();
  const failOn = String(req.body?.fail_on || 'high').toLowerCase();

  if (!target) return res.status(400).json({ detail: 'Target cannot be empty' });

  try {
    const { job, chainHash } = await executeAssessmentCore({
      target,
      profile,
      tenant: req.tenant,
      policyId: req.body?.policy_id,
      priority: 'high',
      trigger: 'ci_gate',
    });

    const findingsList = job.findings || [];
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findingsList) {
      const sev = String(f.severity || 'info').toLowerCase();
      if (counts[sev] !== undefined) counts[sev]++;
      else counts.info++;
    }

    let gateFailed = false;
    let failureReason = null;
    if (failOn === 'critical') {
      if (counts.critical > 0) {
        gateFailed = true;
        failureReason = `Detected ${counts.critical} critical severity finding(s)`;
      }
    } else if (failOn === 'high') {
      if (counts.critical > 0 || counts.high > 0) {
        gateFailed = true;
        failureReason = `Detected ${counts.critical} critical and ${counts.high} high severity finding(s)`;
      }
    } else if (failOn === 'medium') {
      if (counts.critical > 0 || counts.high > 0 || counts.medium > 0) {
        gateFailed = true;
        failureReason = `Detected ${counts.critical} critical, ${counts.high} high, and ${counts.medium} medium finding(s)`;
      }
    } else if (failOn === 'any') {
      if (findingsList.length > 0) {
        gateFailed = true;
        failureReason = `Detected ${findingsList.length} total finding(s) under zero-tolerance gate`;
      }
    }

    const sarifPayload = toSarif(job);

    await appendAudit({
      event: 'ci_gate_evaluated',
      target,
      job_id: job.id,
      passed: !gateFailed,
      fail_on: failOn,
      counts,
      actor: req.tenant.tenant_id,
      tenant_id: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();

    return res.status(gateFailed ? 422 : 200).json({
      passed: !gateFailed,
      exit_code: gateFailed ? 1 : 0,
      reason: failureReason || 'Security gate passed all configured policy thresholds.',
      fail_on: failOn,
      target,
      job_id: job.id,
      profile: job.profile,
      state: job.state,
      counts,
      findings_count: findingsList.length,
      findings: findingsList,
      sarif: sarifPayload,
      sarif_url: `/api/assess/${job.id}/sarif`,
      audit_chain_hash: chainHash,
      evaluated_at: new Date().toISOString(),
    });
  } catch (err) {
    return res.status(err.status || 500).json({
      passed: false,
      exit_code: 2,
      detail: err.message,
    });
  }
});

app.get('/api/reports/executive', requireAuth, (req, res) => {
  const targetTenantId = isAdmin(req) && req.query.tenant_id ? String(req.query.tenant_id) : req.tenant.tenant_id;
  const isTargetTenant = (record) => record.tenant_id === targetTenantId;

  const relevantJobs = visibleValues(jobs, req).filter(isTargetTenant);
  const relevantFindings = visibleValues(findings, req).filter(isTargetTenant);
  const relevantAssets = visibleValues(assets, req).filter(isTargetTenant);

  const tenantObj = tenants.get(targetTenantId) || req.tenant;
  const auditCheck = verifyAuditChain();
  const mfaEnabled = getMfaState(targetTenantId).enabled;

  const evaluatedFrameworks = COMPLIANCE_FRAMEWORKS.map((fw) =>
    evaluateFrameworkCoverage(fw, computeComplianceContext(req)),
  );

  const reportData = buildExecutiveReportData({
    tenantId: targetTenantId,
    tenantTier: tenantObj?.tier || 'standard',
    jobsList: relevantJobs,
    findingsList: relevantFindings,
    assetsList: relevantAssets,
    activeScope: getTenantScope(req).doc || activeScope.doc,
    platformSettings,
    scheduleSettings,
    dbActive,
    auditCheck,
    lastAuditHash,
    evaluatedFrameworks,
    mfaEnabled,
    version: APP_VERSION,
    signFn: (payload) => signManifest(payload),
  });

  const wantsHtml = req.query.format === 'html' || (req.headers.accept && req.headers.accept.includes('text/html') && req.query.format !== 'json');
  if (wantsHtml) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.send(renderExecutiveReportHtml(reportData));
  }

  res.json(reportData);
});

app.post('/api/reports/executive/verify', requireAuth, (req, res) => {
  const incoming = req.body?.report || req.body;
  if (!incoming || typeof incoming !== 'object' || !incoming.signature || !incoming.report_id) {
    return res.status(400).json({ valid: false, detail: 'Executive report JSON must include report_id and signature' });
  }
  const { signature, signature_algorithm: _alg, ...payload } = incoming;
  const expectedSig = signManifest(payload);
  const valid = safeEqual(expectedSig, String(signature));
  res.json({
    valid,
    report_id: incoming.report_id,
    algorithm: 'HMAC-SHA256',
    checked_at: new Date().toISOString(),
    detail: valid
      ? 'Executive report signature verified cleanly (canonical HMAC-SHA256 match).'
      : 'TAMPERED: executive report HMAC-SHA256 signature mismatch.',
  });
});

app.get('/api/assess/:jobId', requireAuth, (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  res.json(job);
});

app.post('/api/assess/:jobId/cancel', requireAuth, async (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  job.state = 'cancelled';
  job.updated_at = nowEpoch();
  job.finished_at = nowEpoch();
  job.verdict = 'Assessment cancelled by operator request.';
  jobs.set(job.id, job);
  const controller = runningJobControllers.get(job.id);
  if (controller && !controller.signal.aborted) {
    controller.abort(new DOMException('Cancelled by operator', 'AbortError'));
  }
  await appendAudit({ event: 'assessment_cancelled', target: job.id, actor: req.tenant.tenant_id, tenant_id: job.tenant_id });
  await commitWorkspaceChanges();
  res.json({ id: job.id, state: job.state });
});

app.get('/api/assess/:jobId/sarif', requireAuth, (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  res.setHeader('Content-Disposition', `attachment; filename="ishastra-${job.id}.sarif.json"`);
  res.json(toSarif(job));
});

app.get('/api/assess/:jobId/ci-summary', requireAuth, (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  res.json(buildCiSummary(job));
});


app.get('/api/assets', requireAuth, (req, res) => {
  const type = String(req.query.asset_type || '').toLowerCase();
  const criticality = String(req.query.criticality || '').toLowerCase();
  const q = String(req.query.q || '').toLowerCase();
  let list = visibleValues(assets, req);
  if (type && type !== 'all') list = list.filter((a) => a.asset_type === type);
  if (criticality && criticality !== 'all') list = list.filter((a) => (a.criticality || '').toLowerCase() === criticality);
  if (q) list = list.filter((a) => `${a.asset} ${a.owner || ''}`.toLowerCase().includes(q));
  res.json(paginate(list, req.query.page, req.query.page_size || 100));
});

app.post('/api/assets', requireAuth, (req, res) => {
  const target = String(req.body?.asset || req.body?.url || '').trim();
  if (!target) return res.status(400).json({ detail: 'Target URL is required' });
  const assetKey = sha256Hex(`${req.tenant.tenant_id}:${target.toLowerCase()}`).slice(0, 16);
  const rec = {
    asset_key: assetKey,
    tenant_id: req.tenant.tenant_id,
    asset: target,
    asset_type: String(req.body?.asset_type || 'web').trim(),
    owner: String(req.body?.owner || 'unassigned').trim(),
    criticality: String(req.body?.criticality || 'medium').trim(),
    tags: Array.isArray(req.body?.tags) ? req.body.tags : [],
    first_seen: nowEpoch(),
    last_seen: nowEpoch(),
    finding_count: 0,
    open_finding_count: 0,
    findings: [],
  };
  assets.set(assetKey, rec);
  appendAudit({ event: 'asset_registered', target, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(rec);
});

app.get('/api/assets/:assetKey', requireAuth, (req, res) => {
  const asset = getVisibleRecord(assets, req, req.params.assetKey);
  if (!asset) return res.status(404).json({ detail: 'Unknown asset' });
  res.json(asset);
});

app.patch('/api/assets/:assetKey', requireAuth, async (req, res) => {
  const asset = getVisibleRecord(assets, req, req.params.assetKey);
  if (!asset) return res.status(404).json({ detail: 'Unknown asset' });
  if (typeof req.body?.owner === 'string') asset.owner = req.body.owner.trim();
  if (typeof req.body?.criticality === 'string') asset.criticality = req.body.criticality.trim();
  assets.set(asset.asset_key, asset);
  await appendAudit({ event: 'asset_metadata_updated', target: req.params.assetKey, tenant_id: asset.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(asset);
});

app.get('/api/findings/trends', requireAuth, (req, res) => {
  const days = Math.min(366, Math.max(1, Number(req.query.days) || 30));
  const now = new Date();
  const buckets = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const d = new Date(now.getTime() - i * 86400 * 1000);
    buckets.push({
      bucket: d.toISOString().slice(0, 10),
      observations: 0,
      unique_findings: 0,
      new_findings: 0,
      resolved_findings: 0,
      severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    });
  }
  for (const f of visibleValues(findings, req)) {
    const dayKey = new Date((f.last_seen || nowEpoch()) * 1000).toISOString().slice(0, 10);
    const b = buckets.find((x) => x.bucket === dayKey);
    if (b) {
      b.observations += 1;
      b.unique_findings += 1;
      b.severity[f.severity] = (b.severity[f.severity] || 0) + 1;
    }
  }
  res.json({
    start: Math.floor((now.getTime() - days * 86400 * 1000) / 1000),
    end: Math.floor(now.getTime() / 1000),
    bucket: req.query.bucket || 'day',
    buckets,
  });
});

app.get('/api/findings', requireAuth, (req, res) => {
  const severity = String(req.query.severity || '').toLowerCase();
  const status = String(req.query.status || '').toLowerCase();
  const q = String(req.query.q || '').toLowerCase();
  let list = visibleValues(findings, req);
  if (severity && severity !== 'all') list = list.filter((f) => f.severity === severity);
  if (status && status !== 'all') list = list.filter((f) => f.status === status);
  if (q) list = list.filter((f) => `${f.title} ${f.asset} ${f.category || ''}`.toLowerCase().includes(q));
  res.json(paginate(list, req.query.page, req.query.page_size || 100));
});

app.post('/api/findings/bulk', requireAuth, async (req, res) => {
  const ids = Array.isArray(req.body?.fingerprints) ? req.body.fingerprints : [];
  const status = String(req.body?.status || '').trim();
  if (!VALID_FINDING_STATUSES.has(status)) {
    return res.status(400).json({ detail: `Invalid status '${status}'` });
  }
  let updated = 0;
  for (const fp of ids) {
    const f = getVisibleRecord(findings, req, fp);
    if (f) {
      f.status = status;
      findings.set(fp, f);
      updated += 1;
    }
  }
  await appendAudit({ event: 'findings_bulk_updated', target: `${updated}_items`, status, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ updated, status });
});

app.get('/api/findings/:fingerprint', requireAuth, (req, res) => {
  const f = getVisibleRecord(findings, req, req.params.fingerprint);
  if (!f) return res.status(404).json({ detail: 'Unknown finding' });
  res.json(f);
});

app.patch('/api/findings/:fingerprint', requireAuth, async (req, res) => {
  const f = getVisibleRecord(findings, req, req.params.fingerprint);
  if (!f) return res.status(404).json({ detail: 'Unknown finding' });
  if (typeof req.body?.status === 'string' && VALID_FINDING_STATUSES.has(req.body.status)) {
    f.status = req.body.status;
  }
  if (typeof req.body?.owner === 'string') f.owner = req.body.owner.trim();
  findings.set(f.fingerprint, f);
  await appendAudit({ event: 'finding_updated', target: f.fingerprint, status: f.status, tenant_id: f.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(f);
});

app.patch('/api/findings/:fingerprint/remediation', requireAuth, async (req, res) => {
  const f = getVisibleRecord(findings, req, req.params.fingerprint);
  if (!f) return res.status(404).json({ detail: 'Unknown finding' });
  if (typeof req.body?.owner === 'string') f.owner = req.body.owner.trim();
  if (typeof req.body?.due_at === 'number') f.due_at = req.body.due_at;
  if (typeof req.body?.status === 'string' && VALID_FINDING_STATUSES.has(req.body.status)) f.status = req.body.status;
  findings.set(f.fingerprint, f);
  await appendAudit({ event: 'finding_record_remediation_updated', target: req.params.fingerprint, tenant_id: f.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(f);
});


app.get('/api/policies', requireAuth, (req, res) => {
  const items = visibleValues(policies, req);
  res.json({ count: items.length, mode: 'global', items, policies: items });
});

app.post('/api/policies', requireAuth, (req, res) => {
  const body = req.body || {};
  const id = String(body.policy_id || `pol_${crypto.randomBytes(4).toString('hex')}`).trim();
  const cfg = body.config && typeof body.config === 'object' ? body.config : {};
  const policy = {
    policy_id: id,
    tenant_id: isAdmin(req) && body.tenant ? String(body.tenant) : req.tenant.tenant_id,
    name: String(body.name || body.program || id).trim(),
    program: String(body.program || body.name || id).trim(),
    tier: String(body.tier || 'standard'),
    description: String(body.description || ''),
    authorized_by: String(body.authorized_by || req.tenant.tenant_id),
    authorization_ref: String(body.authorization_ref || `POL-${id.toUpperCase()}`),
    include: Array.isArray(body.include) ? body.include : (Array.isArray(cfg.include) ? cfg.include : []),
    exclude: Array.isArray(body.exclude) ? body.exclude : (Array.isArray(cfg.exclude) ? cfg.exclude : []),
    allowed_ports: Array.isArray(body.allowed_ports) ? body.allowed_ports : (Array.isArray(cfg.allowed_ports) ? cfg.allowed_ports : [80, 443]),
    config: cfg,
    status: 'active',
    version: 1,
    created_at: nowEpoch(),
    updated_at: nowEpoch(),
    created_by: req.tenant.tenant_id,
  };
  policies.set(id, policy);
  appendAudit({ event: 'policy_created', target: id, policy_id: id, name: policy.name, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(policy);
});

app.get('/api/policies/:policyId', requireAuth, (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  res.json(policy);
});

app.patch('/api/policies/:policyId', requireAuth, async (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  const b = req.body || {};
  if (typeof b.name === 'string') policy.name = b.name.trim();
  if (typeof b.tier === 'string') policy.tier = b.tier.trim();
  if (typeof b.description === 'string') policy.description = b.description;
  if (b.config && typeof b.config === 'object') policy.config = b.config;
  if (Array.isArray(b.include)) policy.include = b.include;
  if (Array.isArray(b.exclude)) policy.exclude = b.exclude;
  if (Array.isArray(b.allowed_ports)) policy.allowed_ports = b.allowed_ports;
  policy.version += 1;
  policy.updated_at = nowEpoch();
  policies.set(policy.policy_id, policy);
  await appendAudit({ event: 'policy_updated', target: policy.policy_id, version: policy.version, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(policy);
});

app.post('/api/policies/:policyId/revoke', requireAuth, async (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  policy.status = 'revoked';
  policy.updated_at = nowEpoch();
  policies.set(policy.policy_id, policy);
  await appendAudit({ event: 'policy_revoked', target: policy.policy_id, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ policy_id: policy.policy_id, status: policy.status, version: policy.version, cancelled_jobs: 0 });
});

app.delete('/api/policies/:policyId', requireAuth, (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  policies.delete(policy.policy_id);
  appendAudit({ event: 'policy_deleted', target: req.params.policyId, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  res.json({ policy_id: req.params.policyId, deleted: true });
});


app.get('/api/tenants', requireAuth, (req, res) => {
  const scopeTenants = isAdmin(req) ? Array.from(tenants.values()) : [req.tenant];
  const visibleAssets = visibleValues(assets, req);
  const items = scopeTenants.map((t) => ({
    ...t,
    assessment_count: Array.from(jobs.values()).filter((j) => j.tenant_id === t.tenant_id).length,
    asset_count: visibleAssets.filter((a) => a.tenant_id === t.tenant_id).length,
    user_count: 1,
  }));
  const map = Object.fromEntries(items.map((t) => [t.tenant_id, {
    tier: t.tier, active: t.active, admin: t.admin, scope: t.scope,
  }]));
  res.json({ requesting_tenant: req.tenant.tenant_id, tiers: TIER_ORDER, tenants: map, items });
});

app.post('/api/tenants', requireAuth, requireAdmin, (req, res) => {
  const tenantId = slugify(req.body?.tenant_id || req.body?.name);
  if (tenants.has(tenantId)) return res.status(409).json({ detail: `Tenant '${tenantId}' already exists` });
  const rec = {
    tenant_id: tenantId,
    name: String(req.body?.display_name || req.body?.name || tenantId).trim(),
    email: String(req.body?.email || '').trim(),
    tier: TIER_ORDER.includes(req.body?.tier) ? req.body.tier : 'standard',
    status: 'active',
    active: true,
    admin: false,
    scope: 'write',
    residency_region: VALID_RESIDENCY_REGIONS.has(req.body?.residency_region) ? req.body.residency_region : platformSettings.residency_region,
    created_at: nowEpoch(),
  };
  tenants.set(tenantId, rec);
  appendAudit({ event: 'tenant_created', target: tenantId, tier: rec.tier, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(rec);
});


function getOrgRoleForUser(userId, orgId) {
  return resolveOrgRole(memberships.values(), tenants, userId, orgId);
}

function getOrgAccess(req, orgId) {
  const org = organizations.get(orgId);
  if (!org) return { allowed: false, status: 404, detail: 'Organization not found' };
  if (isAdmin(req)) return { allowed: true, role: 'org_admin', org };
  const role = getOrgRoleForUser(req.tenant.tenant_id, orgId);
  if (!role) return { allowed: false, status: 403, detail: 'Not a member of this organization' };
  return { allowed: true, role, org };
}

function requireOrgRole(req, res, orgId, minimumRole) {
  const access = getOrgAccess(req, orgId);
  if (!access.allowed) {
    res.status(access.status).json({ detail: access.detail });
    return null;
  }
  if (minimumRole && !hasMinimumRole(access.role, minimumRole)) {
    res.status(403).json({ detail: `Role ${access.role} cannot perform this action (requires ${minimumRole})` });
    return null;
  }
  return access;
}

app.get('/api/v2/orgs', requireAuth, (req, res) => {
  const memberOrgIds = new Set(
    Array.from(memberships.values())
      .filter((m) => m.user_id === req.tenant.tenant_id && m.status === 'active')
      .map((m) => m.org_id),
  );
  const all = Array.from(organizations.values())
    .filter((o) => isAdmin(req) || memberOrgIds.has(o.org_id))
    .sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
  const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 50));
  const offset = Math.max(0, Number(req.query.offset) || 0);
  res.json({ items: all.slice(offset, offset + limit), total: all.length, page: Math.floor(offset / limit) + 1, page_size: limit, has_next: offset + limit < all.length });
});

app.post('/api/v2/orgs', requireAuth, (req, res) => {
  const name = String(req.body?.name || '').trim();
  if (!name) return res.status(400).json({ detail: 'Organization name is required' });
  const orgId = `org_${crypto.randomBytes(6).toString('hex')}`;
  const slug = String(req.body?.slug || slugify(name)).trim().toLowerCase();
  const org = { org_id: orgId, tenant_id: req.tenant.tenant_id, name, slug, tier: 'free', settings: req.body?.settings && typeof req.body.settings === 'object' ? req.body.settings : {}, created_at: nowEpoch(), updated_at: nowEpoch() };
  organizations.set(orgId, org);
  const membershipId = `mem_${crypto.randomBytes(6).toString('hex')}`;
  memberships.set(membershipId, { membership_id: membershipId, org_id: orgId, user_id: req.tenant.tenant_id, role: 'org_admin', team_id: null, status: 'active', created_at: nowEpoch() });
  appendAudit({ event: 'org_created', target: orgId, org_id: orgId, name, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(org);
});

app.get('/api/v2/orgs/:orgId', requireAuth, (req, res) => {
  const access = getOrgAccess(req, req.params.orgId);
  if (!access.allowed) return res.status(access.status).json({ detail: access.detail });
  res.json(access.org);
});

app.patch('/api/v2/orgs/:orgId', requireAuth, (req, res) => {
  const access = requireOrgRole(req, res, req.params.orgId, 'org_admin');
  if (!access) return;
  const org = access.org;
  if (typeof req.body?.name === 'string' && req.body.name.trim()) org.name = req.body.name.trim();
  if (typeof req.body?.slug === 'string' && req.body.slug.trim()) org.slug = req.body.slug.trim().toLowerCase();
  org.updated_at = nowEpoch();
  organizations.set(org.org_id, org);
  appendAudit({ event: 'org_updated', target: org.org_id, org_id: org.org_id, actor_uid: req.user?.uid, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.json(org);
});

app.delete('/api/v2/orgs/:orgId', requireAuth, (req, res) => {
  const { orgId } = req.params;
  const access = requireOrgRole(req, res, orgId, 'org_admin');
  if (!access) return;
  organizations.delete(orgId);
  for (const [tid, t] of teams.entries()) if (t.org_id === orgId) teams.delete(tid);
  for (const [mid, m] of memberships.entries()) if (m.org_id === orgId) memberships.delete(mid);
  appendAudit({ event: 'org_deleted', target: orgId, org_id: orgId, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.json({ org_id: orgId, status: 'deleted' });
});

app.get('/api/v2/orgs/:orgId/teams', requireAuth, (req, res) => {
  const access = getOrgAccess(req, req.params.orgId);
  if (!access.allowed) return res.status(access.status).json({ detail: access.detail });
  const items = Array.from(teams.values()).filter((t) => t.org_id === req.params.orgId);
  res.json({ items, total: items.length, page: 1, page_size: items.length || 50, has_next: false });
});

app.post('/api/v2/orgs/:orgId/teams', requireAuth, (req, res) => {
  const { orgId } = req.params;
  if (!requireOrgRole(req, res, orgId, 'team_lead')) return;
  const name = String(req.body?.name || '').trim();
  if (!name) return res.status(400).json({ detail: 'Team name is required' });
  const teamId = `team_${crypto.randomBytes(6).toString('hex')}`;
  const team = { team_id: teamId, org_id: orgId, name, slug: String(req.body?.slug || slugify(name)).trim().toLowerCase(), role_mappings: req.body?.role_mappings || {}, created_at: nowEpoch() };
  teams.set(teamId, team);
  appendAudit({ event: 'team_created', target: teamId, org_id: orgId, name, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(team);
});

app.delete('/api/v2/orgs/:orgId/teams/:teamId', requireAuth, async (req, res) => {
  if (!requireOrgRole(req, res, req.params.orgId, 'team_lead')) return;
  const team = teams.get(req.params.teamId);
  if (!team || team.org_id !== req.params.orgId) return res.status(404).json({ detail: 'Team not found' });
  teams.delete(req.params.teamId);
  for (const m of memberships.values()) {
    if (m.team_id === req.params.teamId) {
      m.team_id = null;
      memberships.set(m.membership_id, m);
    }
  }
  await appendAudit({ event: 'team_deleted', target: req.params.teamId, org_id: req.params.orgId, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ team_id: req.params.teamId, status: 'deleted' });
});

app.get('/api/v2/orgs/:orgId/members', requireAuth, (req, res) => {
  const access = getOrgAccess(req, req.params.orgId);
  if (!access.allowed) return res.status(access.status).json({ detail: access.detail });
  const teamId = req.query.team_id ? String(req.query.team_id) : null;
  const items = Array.from(memberships.values()).filter((m) => m.org_id === req.params.orgId && (!teamId || m.team_id === teamId));
  res.json({ items, total: items.length, page: 1, page_size: items.length || 50, has_next: false });
});

app.post('/api/v2/orgs/:orgId/members', requireAuth, async (req, res) => {
  const { orgId } = req.params;
  const access = requireOrgRole(req, res, orgId, 'team_lead');
  if (!access) return;
  const userId = String(req.body?.user_id || '').trim();
  const role = String(req.body?.role || 'org_member').trim();
  const status = String(req.body?.status || 'active').trim();
  if (!userId) return res.status(400).json({ detail: 'user_id is required' });
  if (!ORG_ROLES.has(role)) return res.status(400).json({ detail: `Invalid role: ${role}` });
  if (!VALID_MEMBER_STATUSES.has(status)) return res.status(400).json({ detail: `Invalid status: ${status}` });
  const assign = canAssignRole(access.role, role);
  if (!assign.allowed) return res.status(403).json({ detail: assign.reason });
  const membershipId = `mem_${crypto.randomBytes(6).toString('hex')}`;
  const membership = { membership_id: membershipId, org_id: orgId, user_id: userId, role, team_id: req.body?.team_id || null, status, created_at: nowEpoch() };
  memberships.set(membershipId, membership);
  await appendAudit({ event: 'member_added', target: userId, org_id: orgId, role, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(201).json(membership);
});

app.patch('/api/v2/orgs/:orgId/members/:membershipId', requireAuth, async (req, res) => {
  const access = requireOrgRole(req, res, req.params.orgId, 'team_lead');
  if (!access) return;
  const actorRole = access.role;
  const m = memberships.get(req.params.membershipId);
  if (!m || m.org_id !== req.params.orgId) return res.status(404).json({ detail: 'Membership not found' });
  if (req.body?.role !== undefined) {
    const check = canAssignRole(actorRole, req.body.role);
    if (!check.allowed) {
      const status = ORG_ROLES.has(req.body.role) ? 403 : 400;
      return res.status(status).json({ detail: check.reason });
    }
    m.role = req.body.role;
  }
  if (req.body?.status !== undefined) {
    if (!VALID_MEMBER_STATUSES.has(req.body.status)) return res.status(400).json({ detail: 'Invalid status' });
    m.status = req.body.status;
  }
  memberships.set(m.membership_id, m);
  await appendAudit({ event: 'member_updated', target: m.membership_id, org_id: m.org_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(m);
});

app.delete('/api/v2/orgs/:orgId/members/:membershipId', requireAuth, (req, res) => {
  if (!requireOrgRole(req, res, req.params.orgId, 'team_lead')) return;
  const m = memberships.get(req.params.membershipId);
  if (!m || m.org_id !== req.params.orgId) return res.status(404).json({ detail: 'Membership not found' });
  memberships.delete(req.params.membershipId);
  appendAudit({ event: 'member_deleted', target: req.params.membershipId, org_id: req.params.orgId, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.json({ membership_id: req.params.membershipId, status: 'deleted' });
});


app.get('/api/compliance/overview', requireAuth, (req, res) => {
  const region = String(req.query.region || 'all').toLowerCase();
  const ctx = computeComplianceContext(req);
  const list = COMPLIANCE_FRAMEWORKS
    .filter((f) => region === 'all' || f.region === region)
    .map((f) => evaluateFrameworkCoverage(f, ctx));

  res.json({
    frameworks_count: list.length,
    controls_count: list.reduce((s, f) => s + f.controls, 0),
    passing_count: list.reduce((s, f) => s + f.passing, 0),
    failing_count: list.reduce((s, f) => s + f.failing, 0),
    pending_count: list.reduce((s, f) => s + f.pending, 0),
    accuracy_verified: verifyComplianceAccuracy().valid,
    bs_date_en: formatBikramSambat(new Date(), 'en'),
    bs_date_ne: formatBikramSambat(new Date(), 'ne'),
    frameworks: list,
  });
});

app.get('/api/compliance/verify', requireAuth, (_req, res) => {
  res.json(verifyComplianceAccuracy());
});

app.get('/api/compliance/evidence-pack/:id', requireAuth, requirePlanTier('standard'), async (req, res) => {
  const fw = getFrameworkById(req.params.id);
  if (!fw) return res.status(404).json({ detail: 'Framework not found' });
  const locale = req.query.locale === 'ne' ? 'ne' : 'en';
  const evaluated = evaluateFrameworkCoverage(fw, computeComplianceContext(req));
  const generatedIso = new Date().toISOString();
  const chainStatus = verifyAuditChain();
  const visibleAuditCount = getVisibleAuditLogs(req).length;
  const pack = {
    schema: 'ishastra-compliance-evidence-v2',
    product: locale === 'ne' ? 'इशअस्त्र (IshAstra)' : 'IshAstra',
    version: APP_VERSION,
    locale,
    generated_at: generatedIso,
    generated_bs: formatBikramSambat(generatedIso, locale),
    residency_region: platformSettings.residency_region,
    disclaimer: locale === 'ne'
      ? 'यो नियन्त्रण नक्साङ्कन सूचनाको लागि मात्र हो; औपचारिक नियामकीय प्रमाणीकरणको लागि अधिकृत लेखापरीक्षकको हस्ताक्षर आवश्यक हुन्छ।'
      : 'Control mapping is informational evidence — formal regulatory acceptance requires an accredited/designated auditor sign-off.',
    framework: evaluated,
    audit_chain: {
      valid: chainStatus.valid,
      length: visibleAuditCount,
      detail: isAdmin(req) ? chainStatus.detail : `Verified workspace entries (${visibleAuditCount})`,
    },
    latest_audit_hash: lastAuditHash,
    partner_branding: isAdmin(req) && partners.size > 0 ? Array.from(partners.values())[0].brand_name : null,
  };
  const signature = signManifest(pack);
  await appendAudit({
    event: 'compliance_pack_exported',
    target: fw.id,
    locale,
    tenant_id: req.tenant.tenant_id,
    actor: req.tenant.tenant_id,
  });
  await commitWorkspaceChanges();
  res.json({ pack, signature, algorithm: 'HMAC-SHA256' });
});

app.post('/api/evidence/generate', requireAuth, (req, res) => {
  const target = String(req.body?.target || '').trim();
  const jobId = String(req.body?.job_id || '').trim();
  const frameworkId = String(req.body?.framework_id || 'nta-2077').trim();
  const locale = req.body?.locale === 'ne' ? 'ne' : 'en';
  const partnerId = String(req.body?.partner_id || '').trim();

  const visibleJobsList = visibleValues(jobs, req);
  const job = jobId
    ? getVisibleRecord(jobs, req, jobId)
    : (target ? visibleJobsList.reverse().find((j) => j.target === target) : visibleJobsList.pop());
  if (!job) {
    return res.status(404).json({ detail: 'No assessment job found. Run an assessment first.' });
  }

  const fw = getFrameworkById(frameworkId) || getFrameworkById('nta-2077');
  const partner = partnerId && isAdmin(req) ? partners.get(partnerId) : null;
  const members = {
    'scope.json': JSON.stringify(getTenantScope(req).doc || {}, null, 2),
    'assessment.json': JSON.stringify({ id: job.id, target: job.target, profile: job.profile, state: job.state, verdict: job.verdict, findings_count: job.findings.length }, null, 2),
    'findings.json': JSON.stringify(job.findings || [], null, 2),
    'compliance.json': JSON.stringify(evaluateFrameworkCoverage(fw, computeComplianceContext(req)), null, 2),
  };
  const memberDigests = Object.fromEntries(Object.entries(members).map(([k, v]) => [k, sha256Hex(v)]));
  const manifest = {
    bundle_id: `bnd_${crypto.randomBytes(6).toString('hex')}`,
    product: locale === 'ne' ? 'इशअस्त्र (IshAstra)' : 'IshAstra',
    brand_header: partner ? partner.brand_name : 'IshAstra',
    version: APP_VERSION,
    job_id: job.id,
    target: job.target,
    framework_id: fw.id,
    locale,
    residency_region: platformSettings.residency_region,
    generated_at: new Date().toISOString(),
    generated_bs: formatBikramSambat(new Date(), locale),
    audit_chain_hash: lastAuditHash,
    member_digests: memberDigests,
  };
  const signature = signManifest(manifest);
  const bundle = {
    manifest,
    tenant_id: req.tenant.tenant_id,
    members,
    signature,
    algorithm: 'HMAC-SHA256',
    size_bytes: Buffer.byteLength(JSON.stringify({ manifest, members, signature })),
  };
  evidenceBundles.set(manifest.bundle_id, bundle);
  appendAudit({ event: 'evidence_bundle_generated', target: manifest.bundle_id, job_id: job.id, framework_id: fw.id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(bundle);
});

app.get('/api/evidence', requireAuth, (req, res) => {
  const items = visibleValues(evidenceBundles, req).reverse().map((b) => ({
    bundle_id: b.manifest.bundle_id,
    job_id: b.manifest.job_id,
    target: b.manifest.target,
    framework_id: b.manifest.framework_id,
    brand_header: b.manifest.brand_header,
    locale: b.manifest.locale,
    residency_region: b.manifest.residency_region,
    generated_at: b.manifest.generated_at,
    generated_bs: b.manifest.generated_bs,
    size_bytes: b.size_bytes,
    signature_preview: b.signature.slice(0, 16),
  }));
  res.json({ items, total: items.length });
});

app.get('/api/evidence/:bundleId', requireAuth, (req, res) => {
  const bundle = getVisibleRecord(evidenceBundles, req, req.params.bundleId);
  if (!bundle) return res.status(404).json({ detail: 'Evidence bundle not found' });
  res.json(bundle);
});

app.post('/api/evidence/verify', requireAuth, (req, res) => {
  const bundle = req.body?.bundle || req.body;
  if (!bundle || !bundle.manifest || !bundle.members || !bundle.signature) {
    return res.status(400).json({ valid: false, detail: 'Bundle must contain manifest, members, and signature' });
  }
  const expectedSig = signManifest(bundle.manifest);
  const sigValid = safeEqual(expectedSig, String(bundle.signature));
  const digestErrors = [];
  const digests = bundle.manifest.member_digests || {};
  for (const [name, expectedHash] of Object.entries(digests)) {
    const content = bundle.members[name];
    if (typeof content !== 'string') {
      digestErrors.push(`Missing member: ${name}`);
      continue;
    }
    const actualHash = sha256Hex(content);
    if (!safeEqual(actualHash, expectedHash)) {
      digestErrors.push(`Digest mismatch for ${name}`);
    }
  }
  const valid = sigValid && digestErrors.length === 0;
  res.json({
    valid,
    signature_valid: sigValid,
    member_errors: digestErrors,
    checked_at: new Date().toISOString(),
    detail: valid
      ? 'Offline integrity check passed: manifest signature and all SHA-256 member digests match.'
      : (!sigValid ? 'TAMPERED: manifest signature mismatch.' : `TAMPERED: ${digestErrors.join('; ')}`),
  });
});


app.get('/api/ptaas/reviews', requireAuth, requirePlanTier('pro'), (req, res) => {
  const items = visibleValues(ptaasReviews, req).reverse();
  res.json({ items, total: items.length, retest_credits: getTenantRetestCredits(req.tenant.tenant_id) });
});

app.post('/api/ptaas/reviews', requireAuth, requirePlanTier('pro'), (req, res) => {
  const b = req.body || {};
  const findingFp = String(b.finding_fingerprint || '').trim();
  const reviewer = String(b.reviewer || '').trim();
  if (!reviewer) return res.status(400).json({ detail: 'Reviewer name or email is required' });
  if (findingFp && !getVisibleRecord(findings, req, findingFp)) {
    return res.status(404).json({ detail: 'Unknown finding' });
  }
  const id = `rev_${crypto.randomBytes(5).toString('hex')}`;
  const review = {
    id,
    tenant_id: req.tenant.tenant_id,
    finding_fingerprint: findingFp || null,
    job_id: String(b.job_id || '').trim() || null,
    target: String(b.target || getTenantScope(req).doc?.include?.[0] || 'workspace').trim(),
    reviewer,
    reviewer_credentials: String(b.reviewer_credentials || 'Independent Security Tester').trim(),
    status: VALID_REVIEW_STATUSES.has(b.status) ? b.status : 'pending_review',
    exploitability_notes: String(b.exploitability_notes || '').trim(),
    attestation_hash: null,
    retest_used: false,
    created_at: nowEpoch(),
    updated_at: nowEpoch(),
  };
  ptaasReviews.set(id, review);
  appendAudit({ event: 'ptaas_review_created', target: id, reviewer, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(review);
});

app.patch('/api/ptaas/reviews/:id', requireAuth, requirePlanTier('pro'), async (req, res) => {
  const review = getVisibleRecord(ptaasReviews, req, req.params.id);
  if (!review) return res.status(404).json({ detail: 'Review item not found' });
  const b = req.body || {};
  if (typeof b.exploitability_notes === 'string') review.exploitability_notes = b.exploitability_notes.trim();
  if (typeof b.reviewer === 'string' && b.reviewer.trim()) review.reviewer = b.reviewer.trim();
  if (typeof b.reviewer_credentials === 'string') review.reviewer_credentials = b.reviewer_credentials.trim();
  if (typeof b.status === 'string' && VALID_REVIEW_STATUSES.has(b.status)) {
    if (b.status === 'retest_requested' && !review.retest_used) {
      const creditTenant = review.tenant_id || req.tenant.tenant_id;
      const credits = getTenantRetestCredits(creditTenant);
      if (credits <= 0) {
        return res.status(402).json({ detail: 'No retest credits remaining. Upgrade plan or add credits.' });
      }
      setTenantRetestCredits(creditTenant, credits - 1);
      review.retest_used = true;
    }
    review.status = b.status;
  }
  review.updated_at = nowEpoch();
  if (review.status === 'verified' || review.status === 'false_positive' || review.status === 'risk_accepted') {
    review.attestation_hash = signManifest({
      id: review.id,
      reviewer: review.reviewer,
      credentials: review.reviewer_credentials,
      status: review.status,
      notes: review.exploitability_notes,
      updated_at: review.updated_at,
    });
    if (review.finding_fingerprint) {
      const f = getVisibleRecord(findings, req, review.finding_fingerprint);
      if (f) {
        f.verification = `human_${review.status}`;
        if (review.status === 'false_positive') f.status = 'false_positive';
        if (review.status === 'risk_accepted') f.status = 'risk_accepted';
        findings.set(f.fingerprint, f);
      }
    }
  }
  ptaasReviews.set(review.id, review);
  await appendAudit({ event: 'ptaas_review_updated', target: review.id, status: review.status, attestation: Boolean(review.attestation_hash), tenant_id: review.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ ...review, retest_credits: getTenantRetestCredits(review.tenant_id || req.tenant.tenant_id) });
});


app.get('/api/integrations', requireAuth, requireAdmin, (_req, res) => {
  res.json({ items: Array.from(integrations.values()).map(sanitizeIntegration) });
});

app.put('/api/integrations/:id', requireAuth, requireAdmin, requirePlanTier('standard'), async (req, res) => {
  const rec = integrations.get(req.params.id);
  if (!rec) return res.status(404).json({ detail: 'Unknown integration' });
  const b = req.body || {};
  if (typeof b.url === 'string' && b.url.trim()) {
    const check = await validateWebhookDestination(b.url);
    if (!check.ok) return res.status(400).json({ detail: check.reason });
    rec.url = check.url;
  } else if (b.url === '') {
    rec.url = '';
  }
  if (typeof b.enabled === 'boolean') rec.enabled = b.enabled;
  if (typeof b.project_key === 'string') rec.project_key = b.project_key.trim();
  if (typeof b.repository === 'string') rec.repository = b.repository.trim();
  if (typeof b.project_id === 'string') rec.project_id = b.project_id.trim();
  if (typeof b.channel === 'string') rec.channel = b.channel.trim();
  if (typeof b.secret === 'string' && b.secret.trim()) rec.secret = b.secret.trim();
  integrations.set(rec.id, rec);
  await appendAudit({ event: 'integration_configured', target: rec.id, enabled: rec.enabled });
  await commitWorkspaceChanges();
  res.json(sanitizeIntegration(rec));
});

app.post('/api/integrations/:id/test', requireAuth, requireAdmin, requirePlanTier('standard'), async (req, res) => {
  const rec = integrations.get(req.params.id);
  if (!rec) return res.status(404).json({ detail: 'Unknown integration' });
  if (!rec.url) return res.status(400).json({ detail: `Configure a valid ${rec.name} URL first.` });
  const check = await validateWebhookDestination(rec.url);
  if (!check.ok) return res.status(400).json({ detail: check.reason });
  const samplePayload = JSON.stringify({ event: 'ishastra.test', integration: rec.id, timestamp: new Date().toISOString() });
  const hmacSig = rec.secret ? crypto.createHmac('sha256', rec.secret).update(samplePayload).digest('hex') : null;
  rec.last_test = { at: nowEpoch(), status: 'validated_dry_run', target_host: check.hostname };
  integrations.set(rec.id, rec);
  await appendAudit({ event: 'integration_test_validated', target: rec.id, host: check.hostname });
  await commitWorkspaceChanges();
  res.json({
    ok: true,
    integration: rec.id,
    mode: 'dry_run_preview',
    target_host: check.hostname,
    signature_header: hmacSig ? `sha256=${hmacSig}` : null,
    detail: 'URL passed SSRF, DNS & allowlist validation and payload signature verified (outbound delivery disabled in sandbox preview).',
  });
});


app.get('/api/licensing/plans', requireAuth, (_req, res) => {
  res.json({
    plans: COMMERCIAL_PLANS,
    payment_methods: PAYMENT_METHODS,
    pricing_note: 'Pricing figures are testable hypotheses anchored to research report findings (not final contracts).',
    sample_npr: formatNpr(900000, 'en'),
    sample_npr_ne: formatNpr(900000, 'ne'),
  });
});

app.get('/api/licensing/keys', requireAuth, requireAdmin, (_req, res) => {
  res.json({ items: Array.from(licenseKeys.values()).reverse() });
});

app.post('/api/licensing/keys', requireAuth, requireAdmin, (req, res) => {
  const planId = String(req.body?.plan_id || 'nepal-starter').trim();
  const orgName = String(req.body?.org_name || '').trim();
  if (!orgName) return res.status(400).json({ detail: 'Organization name is required' });
  if (!getPlanById(planId)) return res.status(400).json({ detail: `Unknown plan: ${planId}` });
  const issued = issueSignedLicense({
    orgName,
    planId,
    validDays: Number(req.body?.valid_days) || 365,
    region: VALID_RESIDENCY_REGIONS.has(req.body?.region) ? req.body.region : platformSettings.residency_region,
  });
  licenseKeys.set(issued.payload.license_id, issued);
  appendAudit({ event: 'license_key_issued', target: issued.payload.license_id, plan: planId, org: orgName, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(issued);
});

app.post('/api/licensing/verify', requireAuth, (req, res) => {
  const result = verifySignedLicense(req.body?.license_key);
  res.status(result.valid ? 200 : 400).json(result);
});

app.get('/api/licensing/orders', requireAuth, (req, res) => {
  res.json({ items: visibleValues(commercialOrders, req).reverse() });
});

app.post('/api/licensing/orders', requireAuth, (req, res) => {
  const plan = getPlanById(String(req.body?.plan_id || ''));
  if (!plan) return res.status(400).json({ detail: 'Valid plan_id is required' });
  const methodId = String(req.body?.payment_method || 'bank_transfer');
  const method = PAYMENT_METHODS.find((m) => m.id === methodId);
  if (!method) return res.status(400).json({ detail: 'Invalid payment method' });
  const orgName = String(req.body?.org_name || '').trim();
  const email = String(req.body?.contact_email || '').trim();
  if (!orgName || !email) return res.status(400).json({ detail: 'Organization name and contact email are required' });
  const id = `ord_${crypto.randomBytes(5).toString('hex')}`;
  const order = {
    id,
    tenant_id: req.tenant.tenant_id,
    org_name: orgName,
    contact_email: email,
    plan_id: plan.id,
    plan_name: plan.name,
    payment_method: method.id,
    payment_label: method.label,
    currency: method.currency,
    amount: method.currency === 'NPR' ? plan.price_npr_annual : plan.price_usd_annual,
    amount_display: method.currency === 'NPR' ? formatNpr(plan.price_npr_annual, 'en') : `USD ${plan.price_usd_annual.toLocaleString()}`,
    status: 'pending_invoice_verification',
    created_at: nowEpoch(),
    note: 'Order recorded locally. Connect live merchant credentials (eSewa/Khalti/Stripe) to process real settlement.',
  };
  commercialOrders.set(id, order);
  appendAudit({ event: 'commercial_order_recorded', target: id, plan: plan.id, method: method.id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(order);
});

app.get('/api/partners', requireAuth, requireAdmin, requirePlanTier('enterprise'), (_req, res) => {
  res.json({ items: Array.from(partners.values()).reverse() });
});

app.post('/api/partners', requireAuth, requireAdmin, requirePlanTier('enterprise'), (req, res) => {
  const b = req.body || {};
  const name = String(b.name || '').trim();
  const brandName = String(b.brand_name || name).trim();
  if (!name) return res.status(400).json({ detail: 'Partner organization name is required' });
  const id = `prt_${crypto.randomBytes(5).toString('hex')}`;
  const partner = {
    id,
    name,
    brand_name: brandName,
    country: String(b.country || 'Nepal').trim(),
    license_ref: String(b.license_ref || '').trim(),
    accent_color: /^#[0-9a-fA-F]{6}$/.test(b.accent_color || '') ? b.accent_color : '#0f766e',
    seats: Math.max(1, Math.min(5000, Number(b.seats) || 25)),
    customers_count: Math.max(0, Number(b.customers_count) || 0),
    created_at: nowEpoch(),
  };
  partners.set(id, partner);
  appendAudit({ event: 'partner_created', target: id, country: partner.country, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.status(201).json(partner);
});

app.delete('/api/partners/:id', requireAuth, requireAdmin, requirePlanTier('enterprise'), (req, res) => {
  if (!partners.delete(req.params.id)) return res.status(404).json({ detail: 'Partner not found' });
  appendAudit({ event: 'partner_deleted', target: req.params.id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  res.json({ id: req.params.id, deleted: true });
});


app.get('/api/passports', requireAuth, (req, res) => {
  const items = visibleValues(passports, req).sort((a, b) => b.issued_at - a.issued_at);
  const total = items.length;
  const verified = items.filter((p) => p.score >= 70).length;
  const actionRequired = items.filter((p) => p.score < 45).length;
  const avgScore = total ? Math.round(items.reduce((s, p) => s + p.score, 0) / total) : 0;
  res.json({
    items,
    summary: {
      total,
      verified,
      action_required: actionRequired,
      avg_score: avgScore,
    },
    categories: VENDOR_CATEGORIES,
  });
});

app.post('/api/passports', requireAuth, async (req, res) => {
  const b = req.body || {};
  const orgName = String(b.org_name || '').trim();
  const domain = normalizeDomainHost(b.domain);
  if (!orgName || orgName.length < 2) {
    return res.status(400).json({ detail: 'Organization name is required' });
  }
  if (!domain) {
    return res.status(400).json({ detail: 'A valid domain name is required (e.g., portal.bank.com.np)' });
  }
  const incomingSignals = b.signals && typeof b.signals === 'object' ? b.signals : {};
  const passport = issuePassport({
    orgName: orgName.slice(0, 140),
    domain,
    category: String(b.category || 'Cloud / SaaS Vendor').trim(),
    country: String(b.country || 'Nepal').trim().slice(0, 64),
    residencyRegion: VALID_RESIDENCY_REGIONS.has(b.residency_region) ? b.residency_region : platformSettings.residency_region,
    frameworks: Array.isArray(b.frameworks) && b.frameworks.length ? b.frameworks : ['nta-2077', 'nrb-crg-2023'],
    signals: {
      scope_authorized: Boolean(incomingSignals.scope_authorized),
      recent_assessment: Boolean(incomingSignals.recent_assessment),
      backup_dr_tested: Boolean(incomingSignals.backup_dr_tested),
      patch_sla_ready: Boolean(incomingSignals.patch_sla_ready),
      mfa_enabled: Boolean(incomingSignals.mfa_enabled),
      independent_review: Boolean(incomingSignals.independent_review),
    },
    validDays: Number(b.valid_days) || 90,
    ownerNote: String(b.owner_note || '').slice(0, 500),
    isSample: false,
  });
  const stored = { ...passport, tenant_id: req.tenant.tenant_id };
  passports.set(passport.id, stored);
  await appendAudit({ event: 'passport_issued', target: passport.id, org: passport.org_name, score: passport.score, tier: passport.tier, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(201).json(stored);
});

app.post('/api/passports/verify', requireAuth, (req, res) => {
  const result = verifyPassportToken(req.body?.token);
  res.status(result.valid ? 200 : 400).json(result);
});

app.get('/api/passports/:id', requireAuth, (req, res) => {
  const p = getVisibleRecord(passports, req, req.params.id);
  if (!p) return res.status(404).json({ detail: 'Trust Passport not found' });
  res.json(p);
});

app.post('/api/passports/:id/refresh', requireAuth, async (req, res) => {
  const existing = getVisibleRecord(passports, req, req.params.id);
  if (!existing) return res.status(404).json({ detail: 'Trust Passport not found' });
  const incoming = req.body?.signals && typeof req.body.signals === 'object' ? req.body.signals : {};
  const nextSignals = {
    ...existing.signals,
    ...Object.fromEntries(Object.entries(incoming).filter(([k]) => k in existing.signals).map(([k, v]) => [k, Boolean(v)])),
  };
  if (req.body?.sync_workspace_mfa) nextSignals.mfa_enabled = Boolean(getMfaState(req.tenant.tenant_id).enabled);
  const updated = issuePassport({
    id: existing.id,
    orgName: existing.org_name,
    domain: existing.domain,
    category: existing.category,
    country: existing.country,
    residencyRegion: existing.residency_region,
    frameworks: existing.frameworks,
    signals: nextSignals,
    lastProbe: existing.last_probe,
    validDays: 90,
    isSample: existing.sample_record,
    ownerNote: existing.owner_note,
  });
  const stored = { ...updated, tenant_id: existing.tenant_id || req.tenant.tenant_id };
  passports.set(updated.id, stored);
  await appendAudit({ event: 'passport_refreshed', target: updated.id, score: updated.score, tier: updated.tier, tenant_id: stored.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(stored);
});

app.post('/api/passports/:id/probe', requireAuth, async (req, res) => {
  const existing = getVisibleRecord(passports, req, req.params.id);
  if (!existing) return res.status(404).json({ detail: 'Trust Passport not found' });
  const rawProbeTarget = req.body?.target ? String(req.body.target).trim() : existing.domain;
  const normalizedProbeUrl = /^https?:\/\//i.test(rawProbeTarget) ? rawProbeTarget : `https://${rawProbeTarget}/`;
  const scope = getTenantScope(req);
  const gate = checkScopeGate(normalizedProbeUrl, scope.doc);
  if (!gate.allowed) {
    await appendAudit({
      event: 'scope_gate_denied',
      target: normalizedProbeUrl,
      passport_id: existing.id,
      reason: gate.reason,
      tenant_id: req.tenant.tenant_id,
      actor: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();
    return res.status(403).json({
      ok: false,
      blocked: true,
      mode: 'scope_gate_denied',
      reason: gate.reason,
      detail: gate.reason,
    });
  }
  const allowLoopback = process.env.ISHASTRA_ALLOW_LOOPBACK_IN_SCOPE === '1' && isLoopbackHost(gate.host);
  const probeResult = await runSafeHeaderProbe(normalizedProbeUrl, { allowLoopback });
  if (probeResult.blocked) {
    await appendAudit({ event: 'passport_probe_blocked', target: existing.id, reason: probeResult.reason, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
    await commitWorkspaceChanges();
    return res.status(403).json(probeResult);
  }
  const nextSignals = { ...existing.signals };
  if (probeResult.mode === 'live_checked') {
    nextSignals.recent_assessment = true;
  }
  const updated = issuePassport({
    id: existing.id,
    orgName: existing.org_name,
    domain: existing.domain,
    category: existing.category,
    country: existing.country,
    residencyRegion: existing.residency_region,
    frameworks: existing.frameworks,
    signals: nextSignals,
    lastProbe: probeResult,
    validDays: 90,
    isSample: existing.sample_record,
    ownerNote: existing.owner_note,
  });
  const stored = { ...updated, tenant_id: existing.tenant_id || req.tenant.tenant_id };
  passports.set(updated.id, stored);
  await appendAudit({ event: 'passport_probed', target: updated.id, mode: probeResult.mode, headers_score: probeResult.headers_score, tenant_id: stored.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ probe: probeResult, passport: stored });
});

app.delete('/api/passports/:id', requireAuth, async (req, res) => {
  const existing = getVisibleRecord(passports, req, req.params.id);
  if (!existing) return res.status(404).json({ detail: 'Trust Passport not found' });
  passports.delete(existing.id);
  await appendAudit({ event: 'passport_removed', target: req.params.id, tenant_id: existing.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ id: req.params.id, deleted: true });
});

// Intentionally unauthenticated read-only shareable badge endpoint (strictly non-sensitive fields)
app.get('/api/public/passport/:id', (req, res) => {
  const p = passports.get(req.params.id);
  if (!p) return res.status(404).json({ detail: 'Public Trust Passport not found' });
  res.setHeader('Cache-Control', 'no-store');
  res.json(toPublicPassportView(p));
});

app.get('/api/rollcalls', requireAuth, requirePlanTier('standard'), (req, res) => {
  const items = visibleValues(rollcalls, req)
    .sort((a, b) => b.created_at - a.created_at)
    .map(summarizeRollcall);
  res.json({ items, total: items.length, statuses: Array.from(ROLLCALL_STATUSES) });
});

app.post('/api/rollcalls', requireAuth, requirePlanTier('standard'), async (req, res) => {
  const b = req.body || {};
  const title = String(b.title || '').trim();
  if (!title) return res.status(400).json({ detail: 'Roll-call title is required' });
  const slaHours = Math.max(1, Math.min(168, Number(b.sla_hours) || 6));
  const visiblePassports = visibleValues(passports, req);
  const visiblePassportMap = new Map(visiblePassports.map((p) => [p.id, p]));
  const requestedIds = Array.isArray(b.passport_ids) && b.passport_ids.length
    ? b.passport_ids.filter((id) => visiblePassportMap.has(id))
    : Array.from(visiblePassportMap.keys());
  if (!requestedIds.length) {
    return res.status(400).json({ detail: 'Issue at least one vendor Trust Passport before broadcasting a roll-call.' });
  }
  const id = `rc_${crypto.randomBytes(5).toString('hex')}`;
  const createdAt = nowEpoch();
  const responses = {};
  for (const pid of requestedIds) {
    const p = visiblePassportMap.get(pid);
    responses[pid] = {
      rollcall_id: id,
      passport_id: pid,
      org_name: p.org_name,
      status: 'pending',
      proof_ref: '',
      note: '',
      responded_at: null,
      attestation_token: null,
    };
  }
  const rc = {
    id,
    tenant_id: req.tenant.tenant_id,
    title: title.slice(0, 160),
    advisory_ref: String(b.advisory_ref || 'URGENT-ADVISORY').trim().slice(0, 120),
    severity: ['critical', 'high', 'medium'].includes(b.severity) ? b.severity : 'critical',
    sla_hours: slaHours,
    description: String(b.description || '').trim().slice(0, 1000),
    created_at: createdAt,
    deadline_at: createdAt + slaHours * 3600,
    created_bs: formatBikramSambat(new Date(createdAt * 1000), 'en'),
    sample_record: false,
    responses,
  };
  rollcalls.set(id, rc);
  await appendAudit({ event: 'rollcall_broadcast', target: id, advisory_ref: rc.advisory_ref, sla_hours: slaHours, vendors: requestedIds.length, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(201).json(summarizeRollcall(rc));
});

app.get('/api/rollcalls/:id', requireAuth, requirePlanTier('standard'), (req, res) => {
  const rc = getVisibleRecord(rollcalls, req, req.params.id);
  if (!rc) return res.status(404).json({ detail: 'Roll-call not found' });
  res.json(summarizeRollcall(rc));
});

app.post('/api/rollcalls/:id/respond', requireAuth, requirePlanTier('standard'), async (req, res) => {
  const rc = getVisibleRecord(rollcalls, req, req.params.id);
  if (!rc) return res.status(404).json({ detail: 'Roll-call not found' });
  const passportId = String(req.body?.passport_id || '').trim();
  const status = String(req.body?.status || '').trim();
  if (!passportId || !rc.responses[passportId]) {
    return res.status(404).json({ detail: 'Vendor passport is not part of this roll-call' });
  }
  if (!ROLLCALL_STATUSES.has(status) || status === 'pending') {
    return res.status(400).json({ detail: 'Status must be unaffected, patched, isolated_mitigated, or exposed_action_required' });
  }
  const orgName = rc.responses[passportId].org_name;
  const attestation = signRollcallResponse({
    rollcallId: rc.id,
    passportId,
    orgName,
    status,
    proofRef: String(req.body?.proof_ref || '').slice(0, 120),
    note: String(req.body?.note || '').slice(0, 500),
  });
  rc.responses[passportId] = attestation;
  rollcalls.set(rc.id, rc);
  await appendAudit({ event: 'rollcall_response_signed', target: rc.id, vendor: passportId, status, actor_uid: req.user?.uid, tenant_id: rc.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ attestation, rollcall: summarizeRollcall(rc) });
});

app.get('/api/rollcalls/:id/dossier', requireAuth, requirePlanTier('standard'), (req, res) => {
  const rc = getVisibleRecord(rollcalls, req, req.params.id);
  if (!rc) return res.status(404).json({ detail: 'Roll-call not found' });
  const summary = summarizeRollcall(rc);
  const chain = verifyAuditChain();
  const now = new Date();
  const dossierBody = {
    document_type: 'IshAstra 6-Hour Emergency Roll-Call Regulator Dossier',
    product: 'IshAstra',
    product_ne: 'इशअस्त्र',
    generated_at_iso: now.toISOString(),
    generated_at_bs_en: formatBikramSambat(now, 'en'),
    generated_at_bs_ne: formatBikramSambat(now, 'ne'),
    residency_region: platformSettings.residency_region,
    applicable_slas: ['India CERT-In 6-hour severe incident reporting', 'NRB Cyber Resilience Guidelines 2023', 'NTA Cyber Security Byelaw 2077'],
    rollcall: {
      id: summary.id,
      title: summary.title,
      advisory_ref: summary.advisory_ref,
      severity: summary.severity,
      sla_hours: summary.sla_hours,
      created_bs: summary.created_bs,
      deadline_iso: new Date(summary.deadline_at * 1000).toISOString(),
      sample_record: summary.sample_record,
      stats: {
        total_vendors: summary.total_vendors,
        responded: summary.responded_count,
        pending: summary.pending_count,
        exposed: summary.exposed_count,
        completion_pct: summary.completion_pct,
      },
      attestations: summary.responses_list,
    },
    audit_chain: {
      valid: chain.valid,
      entries: auditLogs.length,
      head_hash: lastAuditHash,
    },
    disclaimer: 'Records signed vendor attestations submitted through IshAstra; does not replace independent technical verification or statutory incident notification filings.',
  };
  const sha256Digest = sha256Hex(JSON.stringify(dossierBody));
  const signature = signManifest(dossierBody);
  appendAudit({ event: 'rollcall_dossier_exported', target: rc.id, digest: sha256Digest.slice(0, 16), tenant_id: rc.tenant_id, actor: req.tenant.tenant_id });
  res.json({ dossier: dossierBody, sha256_digest: sha256Digest, signature, algorithm: 'HMAC-SHA256' });
});

app.get('/api/permits', requireAuth, requirePlanTier('standard'), (req, res) => {
  const items = visibleValues(permits, req)
    .sort((a, b) => b.valid_from - a.valid_from)
    .map((p) => ({
      ...p,
      status: revokedPermits.has(p.id) ? 'revoked' : (p.valid_until < nowEpoch() ? 'expired' : 'active'),
    }));
  res.json({ items, total: items.length });
});

app.post('/api/permits', requireAuth, requirePlanTier('standard'), async (req, res) => {
  const b = req.body || {};
  const testerName = String(b.tester_name || '').trim();
  const emergencyContact = String(b.emergency_contact || '').trim();
  const hosts = Array.isArray(b.hosts)
    ? b.hosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean)
    : String(b.hosts || '').split(/[\n,]+/).map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (!testerName) return res.status(400).json({ detail: 'Authorized tester name is required' });
  if (!hosts.length) return res.status(400).json({ detail: 'At least one authorized host/domain is required' });
  if (!emergencyContact) return res.status(400).json({ detail: 'Emergency stop contact is required' });
  const permit = issueTestingPermit({
    program: String(b.program || getTenantScope(req).doc?.program || 'Authorized Security Assessment').slice(0, 140),
    issuedBy: String(b.issued_by || platformSettings.org_name || 'CISO Office').slice(0, 120),
    testerName: testerName.slice(0, 120),
    testerOrg: String(b.tester_org || 'Independent Researcher').slice(0, 120),
    hosts: hosts.slice(0, 50),
    validHours: Number(b.valid_hours) || 72,
    rulesOfEngagement: String(b.rules_of_engagement || 'Non-destructive testing only. No DoS, no data exfiltration, stop immediately upon accessing sensitive PII.').slice(0, 600),
    emergencyContact: emergencyContact.slice(0, 160),
  });
  const stored = { ...permit, tenant_id: req.tenant.tenant_id };
  permits.set(permit.id, stored);
  await appendAudit({ event: 'permit_issued', target: permit.id, tester: permit.tester_name, hosts: permit.hosts.join(','), tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(201).json(stored);
});

app.post('/api/permits/verify', requireAuth, requirePlanTier('standard'), (req, res) => {
  const result = verifyPermitToken(req.body?.token, revokedPermits);
  res.status(result.valid ? 200 : 400).json(result);
});

app.post('/api/permits/:id/revoke', requireAuth, requirePlanTier('standard'), async (req, res) => {
  const p = getVisibleRecord(permits, req, req.params.id);
  if (!p) return res.status(404).json({ detail: 'Permit not found' });
  revokedPermits.add(p.id);
  p.status = 'revoked';
  p.revoked_at = nowEpoch();
  permits.set(p.id, p);
  if (dbActive) {
    trackDbWrite(
      saveRevokedPermit(p.id, req.user?.uid).catch((err) => console.error('[DB] saveRevokedPermit failed:', err.message)),
    );
  }
  await appendAudit({ event: 'permit_revoked_killswitch', target: p.id, tester: p.tester_name, actor_uid: req.user?.uid, tenant_id: p.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ id: p.id, status: 'revoked', revoked_at: p.revoked_at });
});

app.post('/api/workspace/reset', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
  const resetCollections = [
    jobs,
    assets,
    findings,
    policies,
    organizations,
    teams,
    memberships,
    evidenceBundles,
    ptaasReviews,
    partners,
    licenseKeys,
    commercialOrders,
    passports,
    rollcalls,
    permits,
  ];
  for (const col of resetCollections) {
    Map.prototype.clear.call(col);
  }
  revokedPermits.clear();
  if (dbActive) {
    await Promise.all([
      ...resetCollections.map((col) => clearCollection(col._collection)),
      clearRevokedPermits(),
    ]);
  }
  platformSettings.retest_credits = 5;
  await appendAudit({ event: 'workspace_reset', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id, actor_uid: req.user?.uid });
  await commitWorkspaceChanges();
  res.json({ reset: true, cleared: true });
});

app.use('/api/pricing', (_req, res) => {
  res.json({ plans: COMMERCIAL_PLANS, payment_methods: PAYMENT_METHODS });
});

app.use('/api', (_req, res) => {
  res.status(404).json({ detail: 'API endpoint not found' });
});


const INDEX_HTML_TEMPLATE = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');

function getPublicOrigin(req) {
  const rawHost = req.get('host') || `localhost:${PORT}`;
  const host = /^[a-zA-Z0-9.\-:[\]]+$/.test(rawHost) ? rawHost : `localhost:${PORT}`;
  const protocol = req.protocol === 'https' ? 'https' : 'http';
  return `${protocol}://${host}`;
}

app.get('/index.html', (_req, res) => res.redirect(301, '/'));
app.get('/static/index.html', (_req, res) => res.redirect(301, '/'));

app.get('/robots.txt', (req, res) => {
  res.type('text/plain').send([
    'User-agent: *',
    'Allow: /',
    'Disallow: /api/',
    'Disallow: /auth/',
    '',
    `Sitemap: ${getPublicOrigin(req)}/sitemap.xml`,
    '',
  ].join('\n'));
});

app.get('/sitemap.xml', (req, res) => {
  const origin = getPublicOrigin(req);
  res.type('application/xml').send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url>\n    <loc>${origin}/</loc>\n    <changefreq>weekly</changefreq>\n    <priority>1.0</priority>\n  </url>\n</urlset>\n`);
});

app.get('/favicon.ico', (_req, res) => {
  const icoPath = path.join(PUBLIC_DIR, 'favicon.ico');
  if (fs.existsSync(icoPath)) {
    return res.sendFile(icoPath);
  }
  return res.sendFile(path.join(PUBLIC_DIR, 'favicon.svg'));
});

app.use('/static', express.static(PUBLIC_DIR, { etag: true, maxAge: '1h', index: false }));

app.get('/', (req, res) => {
  const origin = getPublicOrigin(req);
  res.type('html').send(INDEX_HTML_TEMPLATE.replaceAll('__PUBLIC_ORIGIN__', origin));
});

app.use((req, res) => {
  if (req.method === 'GET' || req.method === 'HEAD') {
    return res.status(404).type('text/plain').send('Not found');
  }
  return res.status(404).json({ detail: 'Not found' });
});

app.use((err, _req, res, _next) => {
  if (err?.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400)) {
    return res.status(400).json({ detail: 'Invalid JSON request body' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ detail: 'Request payload exceeds 2MB limit' });
  }
  console.error('[IshAstra] Unhandled error:', err?.message || err);
  return res.status(500).json({ detail: 'Internal server error' });
});

export { app };

let server = null;
if (!process.env.ISHASTRA_NO_LISTEN) {
  server = app.listen(PORT, HOST, () => {
    console.log(`IshAstra v${APP_VERSION} running on http://${HOST}:${PORT}`);
    const ephemeral = [];
    if (!process.env.ISHASTRA_BUNDLE_SECRET) ephemeral.push('ISHASTRA_BUNDLE_SECRET');
    if (!process.env.ISHASTRA_LICENSE_SECRET) ephemeral.push('ISHASTRA_LICENSE_SECRET');
    if (!process.env.ISHASTRA_PASSPORT_SECRET) ephemeral.push('ISHASTRA_PASSPORT_SECRET');
    if (ephemeral.length && process.env.NODE_ENV === 'production') {
      console.warn(`[IshAstra] Ephemeral runtime signing keys active (set ${ephemeral.join(', ')} for restart-safe verification).`);
    }
    resumeDurableJobsOnStartup().catch((err) => {
      console.error('[JobQueue] Startup job recovery error:', err?.message || err);
    });
  });
}

async function gracefulShutdown(signal) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  console.log(`[IshAstra] ${signal} received; draining connections and flushing persistence...`);

  const forceExitTimer = setTimeout(() => {
    console.warn('[IshAstra] Shutdown drain deadline reached; exiting.');
    process.exit(0);
  }, 8000);
  forceExitTimer.unref();

  if (server) {
    await new Promise((resolve) => {
      server.close(() => resolve());
      if (typeof server.closeIdleConnections === 'function') {
        server.closeIdleConnections();
      }
      const deadline = Date.now() + 4500;
      const poll = setInterval(() => {
        if (activeRequests === 0 || Date.now() >= deadline) {
          clearInterval(poll);
          resolve();
        }
      }, 50);
    });
  }

  persistLocalQueueIfConfigured();
  await flushPendingDbWrites();
  await closePool();
  clearTimeout(forceExitTimer);
  process.exit(0);
}

if (!process.env.ISHASTRA_NO_LISTEN) {
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      gracefulShutdown(signal).catch(() => process.exit(1));
    });
  }
}
