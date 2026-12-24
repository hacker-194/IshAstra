import './lib/env.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { STATUS_CODES } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import express from 'express';
import {
  COMPLIANCE_FRAMEWORKS,
  evaluateFrameworkCoverage,
  formatBikramSambat,
  getFrameworkById,
  verifyComplianceAccuracy,
} from './lib/compliance.js';
import { verifyMfaCode } from './lib/mfa.js';
import {
  checkScopeGate,
  getAllowedPorts,
  isLoopbackAllowed,
  loadScopeFromFile,
  narrowScopeWithPolicy,
  normalizeHostPattern,
  readHostPatterns,
  readTarget,
} from './lib/scope_gate.js';
import { canonicalTarget, isOpenFinding, recordFinding } from './lib/findings.js';
import { runSafeHeaderProbe, validateExternalUrl, validateWebhookDestination } from './lib/ssrf_guard.js';
import { createErrorMonitor } from './lib/error_monitor.js';
import { computeScopeApprovalHash, findMatchingApproval } from './lib/approvals.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerOrgRoutes } from './routes/orgs.js';
import { registerComplianceRoutes } from './routes/compliance.js';
import { registerTrustNetworkRoutes } from './routes/trust_network.js';
import { registerApprovalRoutes } from './routes/approvals.js';
import { registerImportRoutes } from './routes/imports.js';
import { registerOpsRoutes } from './routes/ops.js';
import { registerRegulatoryRoutes } from './routes/regulatory_controls.js';
import { runAdapterScan } from './lib/scanner.js';
import {
  canonicalJson,
  computeChainHash,
  formatAuditAsCef,
  formatAuditAsNdjson,
  safeEqual,
  signAuditCheckpoint,
  verifyAuditChainEntries,
} from './lib/audit_chain.js';
import { createRateLimiter } from './lib/rate_limit.js';
import {
  ADAPTER_LIST,
  CI_THRESHOLDS,
  PROFILE_TIME_BUDGETS,
  PROFILES,
  SLA_DAYS,
  buildCiSummary,
  buildSarifReport,
  evaluateAdapterRuns,
  evaluateCiGate,
  synthesizeRawFindings,
} from './lib/adapters.js';
import {
  PERMISSIONS,
  TIER_ORDER,
  getEntitlementsForTier,
  getPermissionsForRole,
  hasMinimumRole,
  hasPermission,
  meetsPlanTier,
  normalizeKeyRole,
  resolveOrgRole,
} from './lib/permissions.js';
import { closePool, isDatabaseConfigured, pingDatabase } from './src/db/index.ts';
import {
  appendAuditTransactional,
  bumpClusterRevision,
  clearCollection,
  deleteRecord,
  getAllState,
  getClusterRevision,
  loadAllRecords,
  loadAuditChain,
  loadRevokedPermits,
  saveRevokedPermit,
  saveState,
  toStorable,
  tryClaimQueuedJob,
  upsertRecord,
  upsertRecords,
  upsertUser,
  verifyAuditChainFromDb,
  withSchedulerLock,
} from './src/db/store.ts';
import { adminAuth, publicFirebaseConfig } from './src/lib/firebase-admin.ts';
import { validateProductionConfig } from './lib/config.js';
import { isEmailAllowedByPolicy, parseCsvList } from './lib/auth_guard.js';
import { buildExecutiveReportData, renderExecutiveReportHtml } from './lib/executive_report.js';
import { findRecoverableJobs, loadLocalQueueSnapshot, resolveQueueFilePath, saveLocalQueueSnapshot } from './lib/job_queue.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');

const PORT = Number(process.env.PORT || 3000); // 0 lets the system choose one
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
const ADMIN_FIREBASE_EMAILS = new Set(parseCsvList(process.env.ISHASTRA_ADMIN_EMAILS));

// POST routes that only compute an answer, so read-only keys may call them
const READ_ONLY_POSTS = new Set([
  '/api/compliance/packs/load',
  '/api/evidence/verify',
  '/api/passports/verify',
  '/api/permits/verify',
  '/api/reports/executive/verify',
  '/api/scope/check',
]);
const VALID_FINDING_STATUSES = new Set(['open', 'in_progress', 'resolved', 'false_positive', 'risk_accepted']);
const VALID_REVIEW_STATUSES = new Set(['pending_review', 'verified', 'false_positive', 'risk_accepted', 'retest_requested']);
const VALID_RESIDENCY_REGIONS = new Set(['nepal-onprem', 'airgap', 'india-mumbai', 'singapore', 'indonesia-jakarta']);

const activeScope = loadScopeFromFile(__dirname);
let replacedScope = null; // the stored scope, when the scope file overruled it at this start

// Whether the scope file was edited, added or removed since the stored scope was saved. Asked only at a start.
function scopeFileDecides(stored) {
  if (activeScope.doc && stored.file_hash !== undefined) return stored.file_hash !== activeScope.file_hash;
  return stored.source !== 'runtime-updated';
}

const nowEpoch = () => Math.floor(Date.now() / 1000);
const httpError = (status, message, code) => Object.assign(new Error(message), { status, expose: true, code });
const slugify = (text) =>
  String(text || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'item';

// Runs tasks one at a time, in the order they were added.
function createTaskQueue() {
  let last = Promise.resolve();
  return (task) => {
    const run = last.then(task);
    last = run.catch(() => {});
    return run;
  };
}

let needsReload = true; // memory is not loaded yet, or may differ from PostgreSQL
let dbHydratePromise = null;
let changesDuringReload = null; // re-applied on top of the loaded rows, so a reload cannot drop them
let localClusterRev = -1;
let isShuttingDown = false;
let activeRequests = 0;
const pendingDbWrites = new Set();
const ownDbWrites = new AsyncLocalStorage(); // each request waits for, and fails on, only its own writes
const currentActor = new AsyncLocalStorage(); // the user or API key behind a request, for its audit entries
const inRevisionQueue = createTaskQueue();
const inAuditQueue = createTaskQueue();
const inSingletonQueue = createTaskQueue();
const dbActive = isDatabaseConfigured();
const dbCollections = new Map();
let lastAuditHash = '0'.repeat(64);
let auditSeq = 0;
let auditCheckpoint = null;
const AUDIT_MEMORY_LIMIT = 5000;

// The tracked promise resolves to the error, if any, so a write nobody waits for cannot crash the process.
function trackDbWrite(write) {
  const tracked = write.then(() => null, (err) => {
    needsReload = true;
    return err;
  });
  pendingDbWrites.add(tracked);
  tracked.then(() => pendingDbWrites.delete(tracked));
  ownDbWrites.getStore()?.push(tracked);
}

async function flushDbWrites() {
  const failure = (await Promise.all(ownDbWrites.getStore()?.splice(0) ?? pendingDbWrites)).find(Boolean);
  if (failure) throw failure;
}

class DbMap extends Map {
  constructor(collectionName, initialEntries) {
    super();
    this._collection = collectionName;
    this._inOrder = createTaskQueue(); // an older value must not land on top of a newer one
    dbCollections.set(collectionName, this);
    if (initialEntries) {
      for (const [k, v] of initialEntries) super.set(k, v);
    }
  }
  setRaw(key, value) {
    return super.set(key, value);
  }
  _change(applyInMemory, writeToDb) {
    changesDuringReload?.push(applyInMemory);
    if (dbActive) trackDbWrite(this._inOrder(writeToDb));
    applyInMemory();
  }
  set(key, value) {
    this._change(
      () => super.set(key, value),
      () => upsertRecord(this._collection, String(key), value, { tenantId: value?.tenant_id || DEFAULT_TENANT_ID }),
    );
    return this;
  }
  setMany(entries) {
    // One statement cannot write a key twice, so the last value of a repeated key wins.
    const rows = Array.from(new Map(entries), ([key, value]) => ({
      recordId: String(key),
      data: value,
      tenantId: value?.tenant_id || DEFAULT_TENANT_ID,
    }));
    this._change(
      () => { for (const row of rows) super.set(row.recordId, row.data); },
      () => upsertRecords(this._collection, rows),
    );
    return this;
  }
  delete(key) {
    const existed = this.has(key);
    if (existed) this._change(() => super.delete(key), () => deleteRecord(this._collection, String(key)));
    return existed;
  }
  clear() {
    this._change(() => super.clear(), () => clearCollection(this._collection));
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
};

const SCHEDULE_SECONDS = { hourly: 3600, daily: 86400, weekly: 604800 };
const scheduleSettings = {
  enabled: false,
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
    mfaStates.setRaw(key, state);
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
const incidents = new DbMap('incidents');
const ptaasReviews = new DbMap('ptaas_reviews');
const integrations = new DbMap('integrations', [
  ['jira', { id: 'jira', name: 'Jira', enabled: false, url: '', project_key: '', secret_configured: false, secret: '', last_test: null }],
  ['github', { id: 'github', name: 'GitHub Issues', enabled: false, url: '', repository: '', secret_configured: false, secret: '', last_test: null }],
  ['gitlab', { id: 'gitlab', name: 'GitLab Issues', enabled: false, url: '', project_id: '', secret_configured: false, secret: '', last_test: null }],
  ['slack', { id: 'slack', name: 'Slack', enabled: false, url: '', channel: '#security-alerts', secret_configured: false, secret: '', last_test: null }],
  ['webhook', { id: 'webhook', name: 'HMAC Webhook', enabled: false, url: '', secret_configured: false, secret: '', last_test: null }],
]);
const auditLogs = [];

const passports = new DbMap('passports');
const permits = new DbMap('permits');
const approvals = new DbMap('approvals');
const domainVerifications = new DbMap('domain_verifications');
const revokedPermits = new Set();

const errorMonitor = createErrorMonitor({
  webhookUrl: process.env.ISHASTRA_ERROR_WEBHOOK_URL || '',
  service: 'ishastra',
  version: APP_VERSION,
});

const QUEUE_FILE_PATH = dbActive ? null : resolveQueueFilePath();
const runningJobs = new Map(); // job id -> { controller, scopeDoc } of the scans of this instance

function evictOldestAuditEntryIfNeeded() {
  while (auditLogs.length > AUDIT_MEMORY_LIMIT) {
    const evicted = auditLogs.shift();
    const nextSeq = (auditCheckpoint ? Number(auditCheckpoint.seq) : 0) + 1;
    auditCheckpoint = signAuditCheckpoint(
      {
        seq: nextSeq,
        chain_hash: evicted.chain_hash,
        evicted_count: nextSeq,
        updated_at: nowEpoch(),
      },
      AUDIT_HMAC_KEY,
    );
  }
}

function persistLocalQueueIfConfigured() {
  if (dbActive || !QUEUE_FILE_PATH) return;
  saveLocalQueueSnapshot(QUEUE_FILE_PATH, {
    jobsMap: jobs,
    tenantScopesMap: tenantScopes,
    activeScope,
    auditSnapshot: {
      seq: auditSeq,
      last_hash: lastAuditHash,
      checkpoint: auditCheckpoint,
      entries: auditLogs,
    },
  });
}

if (!dbActive && QUEUE_FILE_PATH) {
  const localSnap = loadLocalQueueSnapshot(QUEUE_FILE_PATH);
  const storedScope = localSnap.scopes?.admin;
  if (storedScope && scopeFileDecides(storedScope)) replacedScope = storedScope;
  else Object.assign(activeScope, storedScope);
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
  if (localSnap.audit && Array.isArray(localSnap.audit.entries)) {
    auditLogs.length = 0;
    for (const entry of localSnap.audit.entries) {
      auditLogs.push(entry);
    }
    auditCheckpoint = localSnap.audit.checkpoint || null;
    auditSeq = Number(localSnap.audit.seq || auditLogs.length);
    lastAuditHash = String(
      localSnap.audit.last_hash
        || auditLogs[auditLogs.length - 1]?.chain_hash
        || auditCheckpoint?.chain_hash
        || '0'.repeat(64),
    );
  }
}

const singletons = {
  platform_settings: platformSettings,
  active_scope: activeScope,
  schedule_settings: scheduleSettings,
};
const savedSingletons = new Map(); // name -> JSON last read from, or sent to, PostgreSQL

// Saves only what changed: saving everything would overwrite newer values from another instance.
function persistSingletons() {
  for (const [name, value] of Object.entries(singletons)) {
    const json = JSON.stringify(value);
    if (json === savedSingletons.get(name)) continue;
    savedSingletons.set(name, json);
    changesDuringReload?.push(() => {
      Object.assign(value, JSON.parse(json));
      savedSingletons.set(name, json);
    });
    trackDbWrite(inSingletonQueue(() => saveState(name, JSON.parse(json))));
  }
}

async function commitWorkspaceChanges() {
  await reauthorizeRunningJobs(); // whatever changed, no scan continues without its authorization
  if (!dbActive) {
    persistLocalQueueIfConfigured();
    return;
  }
  persistSingletons();
  await flushDbWrites();
  await inRevisionQueue(async () => {
    const rev = await bumpClusterRevision();
    // A larger step means another instance committed in between, so the next request must reload.
    if (rev === localClusterRev + 1) localClusterRev = rev;
  });
}

// Runs in the audit queue, so no entry is added between reading the rows and using them.
async function reloadAuditLog() {
  const rows = await loadAuditChain(AUDIT_MEMORY_LIMIT + 1);
  const evicted = rows.length > AUDIT_MEMORY_LIMIT ? rows.shift() : null;
  auditCheckpoint = evicted && signAuditCheckpoint(
    {
      seq: Number(evicted.seq),
      chain_hash: evicted.chainHash,
      evicted_count: Number(evicted.seq),
      updated_at: nowEpoch(),
    },
    AUDIT_HMAC_KEY,
  );
  auditLogs.length = 0;
  for (const row of rows) auditLogs.push({ ...row.payload, prev_hash: row.prevHash, chain_hash: row.chainHash });
  const newest = rows.at(-1);
  // One changed entry is for the audit check to report. When both ends fail, this is not the key of the log, and
  // entries sealed with it would break the log for good.
  const isSealed = (row) => safeEqual(row.chainHash, computeChainHash(row.prevHash, row.payload, AUDIT_HMAC_KEY));
  if (newest && !isSealed(newest) && !isSealed(rows[0])) {
    throw new Error('ISHASTRA_AUDIT_HMAC_KEY is not the key that sealed the audit log. Put the previous value back; if it is lost, see "Lost audit key" in DEPLOYMENT.md.');
  }
  auditSeq = Number(newest?.seq || 0);
  lastAuditHash = newest?.chainHash || '0'.repeat(64);
}

async function hydrateWorkspaceSnapshot() {
  needsReload = false; // a write that fails from here on asks for another reload
  changesDuringReload = [];
  try {
    // Writes already sent will be in the snapshot; later ones are collected in changesDuringReload.
    await Promise.all(pendingDbWrites);
    // The revision is read before the rows: a commit landing in between then only costs one more reload.
    await inRevisionQueue(async () => { localClusterRev = await getClusterRevision(); });
    const [stateObj, rows, revokedIds] = await Promise.all([
      getAllState(),
      loadAllRecords(),
      loadRevokedPermits(),
      inAuditQueue(reloadAuditLog),
    ]);

    // Releases up to 4.0.2 stored "enabled" for a schedule nobody had saved and that never ran.
    if (stateObj.schedule_settings && !stateObj.schedule_settings.next_run_at) stateObj.schedule_settings.enabled = false;
    const firstLoad = savedSingletons.size === 0;
    for (const [name, value] of Object.entries(singletons)) {
      const changedHere = savedSingletons.has(name) && savedSingletons.get(name) !== JSON.stringify(value);
      if (changedHere) continue; // a request in progress is about to save it
      savedSingletons.delete(name);
      const stored = stateObj[name];
      if (!stored || typeof stored !== 'object') continue;
      if (firstLoad && value === activeScope) {
        if (scopeFileDecides(stored)) replacedScope = stored;
        else Object.assign(value, stored);
        savedSingletons.set(name, JSON.stringify({ ...value, file_hash: undefined, ...stored })); // the next commit saves a difference
      } else {
        Object.assign(value, stored);
        savedSingletons.set(name, JSON.stringify(value));
      }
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

    // Older releases also kept the admin MFA state here; its workspace_records row wins when both exist.
    if (stateObj.mfa_state && typeof stateObj.mfa_state === 'object') {
      mfaStates.setRaw(DEFAULT_TENANT_ID, { ...emptyMfaState(), ...stateObj.mfa_state });
    }
    for (const row of rows) dbCollections.get(row.collection)?.setRaw(row.recordId, row.data);
    for (const id of revokedIds) revokedPermits.add(id);
    for (const reapply of changesDuringReload) reapply();

    if (rows.length === 0 && !stateObj.cluster_rev) {
      await appendAudit({ event: 'workspace_initialized', target: 'ishastra', version: APP_VERSION });
      await commitWorkspaceChanges();
    }
  } catch (err) {
    needsReload = true;
    throw err;
  } finally {
    changesDuringReload = null;
  }
  await ownDbWrites.run([], async () => { // another instance may have withdrawn an authorization
    if (await reauthorizeRunningJobs()) await commitWorkspaceChanges();
  });
}

async function ensureDbHydrated({ checkRevision = false } = {}) {
  if (!dbActive) return;
  if (dbHydratePromise) await dbHydratePromise;
  if (!needsReload) {
    if (!checkRevision) return;
    const knownRev = localClusterRev;
    const remoteRev = await getClusterRevision();
    await inRevisionQueue(() => {}); // lets this instance's own commits finish counting
    const inSync = remoteRev >= knownRev && remoteRev <= localClusterRev;
    if (inSync && !needsReload && !dbHydratePromise) return;
  }
  dbHydratePromise ??= hydrateWorkspaceSnapshot().finally(() => {
    dbHydratePromise = null;
  });
  return dbHydratePromise;
}

function appendAudit(entry, opts = {}) {
  const inferredTenant = entry.tenant_id
    || (typeof entry.actor === 'string' && tenants.has(entry.actor) ? entry.actor : DEFAULT_TENANT_ID);
  const record = toStorable({
    timestamp: nowEpoch(),
    actor_uid: currentActor.getStore(),
    ...entry,
    tenant_id: inferredTenant,
  });

  const failMode = String(process.env.ISHASTRA_AUDIT_FAILURE_MODE || '').trim().toLowerCase();
  const shouldFailSim = failMode === 'all'
    || (failMode === 'fail_assessments' && String(record.event || '').startsWith('assessment_'));
  if (shouldFailSim) {
    const simErr = new Error(`Audit persistence failed for event ${record.event}`);
    if (opts.strict) return Promise.reject(simErr);
    console.error('[Audit] Simulated failure:', simErr.message);
    return Promise.resolve(lastAuditHash);
  }

  if (!dbActive) {
    const prevHash = lastAuditHash;
    const chainHash = computeChainHash(prevHash, record, AUDIT_HMAC_KEY);
    lastAuditHash = chainHash;
    auditSeq += 1;
    auditLogs.push({ ...record, prev_hash: prevHash, chain_hash: chainHash });
    evictOldestAuditEntryIfNeeded();
    return opts.strict ? Promise.resolve(chainHash) : chainHash;
  }

  const entryId = `aud_${Date.now()}_${crypto.randomBytes(6).toString('hex')}`;
  const runWrite = inAuditQueue(async () => {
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
    if (committed.prevHash !== lastAuditHash) needsReload = true; // another instance added entries first
    lastAuditHash = committed.chainHash;
    auditSeq = committed.seq;
    auditLogs.push({ ...record, prev_hash: committed.prevHash, chain_hash: committed.chainHash });
    evictOldestAuditEntryIfNeeded();
    return committed.chainHash;
  });

  trackDbWrite(runWrite); // so commitWorkspaceChanges() refuses to confirm a change that was not audited
  return opts.strict ? runWrite : runWrite.catch(() => lastAuditHash);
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

function verifyAuditChain() {
  const result = verifyAuditChainEntries(
    auditLogs,
    AUDIT_HMAC_KEY,
    auditCheckpoint ? { checkpoint: auditCheckpoint } : {},
  );
  return {
    ...result,
    source: auditCheckpoint ? 'checkpoint+memory' : 'memory',
  };
}

async function verifyAuditChainAsync() {
  if (dbActive) {
    return verifyAuditChainFromDb(
      (prev, payload) => computeChainHash(prev, payload, AUDIT_HMAC_KEY),
      safeEqual,
      1000,
    );
  }
  return verifyAuditChain();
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

const isActiveTenant = (tenant) => Boolean(tenant?.active) && tenant.status === 'active';

/** Why this person, or a key of this workspace, gets no access; null when it does. */
function accessRefusal(tenant, email = tenant?.owner_email) {
  if (email && !ADMIN_FIREBASE_EMAILS.has(email) && !isEmailAllowedByPolicy(email, process.env).allowed) {
    return `${email} has no access to this server. Ask its administrator for access.`;
  }
  return !tenant || isActiveTenant(tenant) ? null : 'This workspace is suspended. Ask the platform administrator.';
}

const lastRefusals = new Map(); // one audit entry per person and hour, so that refused requests cannot fill the log
function recordRefusedSignIn(who, reason) {
  if (nowEpoch() - (lastRefusals.get(who) ?? 0) < 3600) return;
  if (lastRefusals.size >= 10_000) lastRefusals.clear();
  lastRefusals.set(who, nowEpoch());
  appendAudit({ event: 'sign_in_refused', target: who, reason, actor: who });
}

async function resolveTenantAsync(req) {
  const authHeader = req.get('authorization') || '';
  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (!token) return null;
    if (CONFIGURED_API_KEY && safeEqual(token, CONFIGURED_API_KEY)) {
      return {
        tenant: tenants.get(DEFAULT_TENANT_ID),
        method: 'api_key',
        role: 'admin',
        permissions: getPermissionsForRole('admin'),
        apiKeyId: 'master-key',
        user: null,
      };
    }
    const tokenHash = sha256Hex(token);
    for (const rec of apiKeys.values()) {
      const hashMatch = Boolean(rec.secret_hash) && safeEqual(rec.secret_hash, tokenHash);
      const legacyMatch = !rec.secret_hash && Boolean(rec.secret) && safeEqual(rec.secret, token);
      if (!rec.active || (!hashMatch && !legacyMatch)) continue;
      const tenant = tenants.get(rec.tenant_id);
      if (!tenant) return null;
      const refused = accessRefusal(tenant);
      if (refused) return { refused, who: rec.id };
      if (legacyMatch) {
        // Migrate legacy plaintext keys on first successful use; remove once no old rows remain.
        rec.secret_hash = tokenHash;
        delete rec.secret;
      }
      const keyRole = normalizeKeyRole(rec.role, 'operator');
      if (legacyMatch || nowEpoch() - (rec.last_used || 0) >= 60) { // not a database write per request
        rec.last_used = nowEpoch();
        apiKeys.set(rec.id, rec);
      }
      return {
        tenant,
        method: 'api_key',
        role: keyRole,
        permissions: getPermissionsForRole(keyRole),
        apiKeyId: rec.id,
        user: null,
      };
    }
    let decoded;
    try {
      decoded = await adminAuth.verifyIdToken(token);
    } catch (err) {
      if (/fetching public keys/i.test(err?.message)) throw err; // this server cannot reach Google: not the person's fault
      return null;
    }
    const email = decoded.email_verified === true ? String(decoded.email || '').trim().toLowerCase() : '';
    if (!email) return { refused: 'Your account has no verified e-mail address.', who: decoded.uid };
    const tid = ADMIN_FIREBASE_EMAILS.has(email) ? DEFAULT_TENANT_ID : `user_${sha256Hex(email).slice(0, 12)}`;
    let tenant = tenants.get(tid);
    const refused = accessRefusal(tenant, email);
    if (refused) return { refused, who: email };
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
    if (dbActive) {
      await upsertUser(decoded.uid, decoded.email || '', decoded.name || '');
    }
    const fbRole = tenant.admin ? 'admin' : 'approver';
    return {
      tenant,
      method: 'firebase',
      role: fbRole,
      permissions: getPermissionsForRole(fbRole),
      user: {
        uid: decoded.uid,
        email: decoded.email || '',
        name: decoded.name || decoded.email || 'User',
        picture: decoded.picture || '',
      },
    };
  }
  if (CONFIGURED_API_KEY || dbActive) return null;
  return {
    tenant: tenants.get(DEFAULT_TENANT_ID),
    method: 'local',
    role: 'admin',
    permissions: getPermissionsForRole('admin'),
    user: null,
  };
}

async function requireAuth(req, res, next) {
  try {
    const resolved = await resolveTenantAsync(req);
    if (resolved?.refused) {
      recordRefusedSignIn(resolved.who, resolved.refused);
      return res.status(403).json({ detail: resolved.refused });
    }
    if (!resolved || !resolved.tenant) {
      return res.status(401).json({ detail: 'Sign in with Google or provide a valid API key.' });
    }
    req.tenant = resolved.tenant;
    req.authMethod = resolved.method;
    req.actorRole = resolved.role || (resolved.tenant.admin ? 'admin' : 'operator');
    req.permissions = Array.isArray(resolved.permissions) ? resolved.permissions : getPermissionsForRole(req.actorRole);
    req.user = resolved.user;
    req.actorId = resolved.user?.uid || resolved.apiKeyId || resolved.tenant.tenant_id;
    const changesNothing = ['GET', 'HEAD'].includes(req.method) || READ_ONLY_POSTS.has(req.route.path);
    return currentActor.run(req.actorId, () => ownDbWrites.run([], () => (
      changesNothing ? next() : requirePermission(PERMISSIONS.ASSESS_RUN)(req, res, next)
    )));
  } catch (err) {
    console.error('[Auth] Error:', err?.message || err);
    return res.status(503).json({ detail: 'Authentication or database service temporarily unavailable.' });
  }
}

function isAdmin(req) {
  return Boolean(req.tenant?.admin) && req.actorRole === 'admin';
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req)) return res.status(403).json({ detail: 'Administrator workspace access required' });
  return next();
}

function requirePermission(permission) {
  return (req, res, next) => {
    if (!hasPermission(req.actorRole, permission)) {
      appendAudit({
        event: 'permission_denied',
        target: req.path,
        required_permission: permission,
        role: req.actorRole || 'unknown',
        tenant_id: req.tenant?.tenant_id || DEFAULT_TENANT_ID,
        actor: req.tenant?.tenant_id || DEFAULT_TENANT_ID,
      });
      return res.status(403).json({
        detail: `Permission '${permission}' required (current role: ${req.actorRole || 'none'})`,
      });
    }
    return next();
  };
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
      detail: `This workspace has the tier '${req.tenant?.tier || 'free'}'; this feature needs '${minimumTier}' or higher. Ask the platform administrator to change it.`,
    });
  };
}

function isMfaRequired() {
  return platformSettings.mfa_required || process.env.ISHASTRA_REQUIRE_MFA === '1';
}

async function requireMfaIfEnforced(req, res, next) {
  if (!isMfaRequired()) return next();
  if (!getMfaState(req.tenant.tenant_id).enabled) {
    return res.status(403).json({
      detail: 'MFA enrollment is required before this privileged action. Complete MFA setup first.',
      code: 'mfa_enrollment_required',
    });
  }
  if (await passesMfaCheck(req, res)) return next();
}

// Answers the request itself, and returns false, when the code is missing or refused.
async function passesMfaCheck(req, res) {
  const code = String(req.get('x-mfa-code') || req.body?.mfa_code || req.body?.code || '').trim();
  if (!code) {
    res.status(403).json({ detail: 'MFA verification required (provide X-MFA-Code header)', code: 'mfa_code_required' });
    return false;
  }
  const tenantId = req.tenant.tenant_id;
  const state = getMfaState(tenantId);
  const { ok, method, retryAfter } = verifyMfaCode(state, code, req.actorId);
  mfaStates.set(tenantId, state);
  if (method !== 'totp') {
    await appendAudit({ event: ok ? 'mfa_recovery_code_used' : 'mfa_code_rejected', target: tenantId, tenant_id: tenantId, actor: tenantId });
  }
  await commitWorkspaceChanges(); // before the action: a used recovery code must not work again on any instance
  if (ok) return true;
  if (retryAfter) {
    res.set('Retry-After', String(retryAfter));
    res.status(429).json({ detail: `Too many wrong MFA codes. Try again in ${Math.ceil(retryAfter / 60)} minute(s).`, code: 'mfa_locked' });
  } else {
    res.status(403).json({ detail: 'That MFA code is not valid. Enter the current 6-digit code or an unused recovery code.', code: 'mfa_code_required' });
  }
  return false;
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

/** The records of one workspace, on which its reports and control statements rest. Never those of another workspace. */
async function computeComplianceContext(tenantId) {
  const workspace = { tenant: { tenant_id: tenantId } }; // carries no admin role
  return {
    jobs: visibleValues(jobs, workspace),
    findings: visibleValues(findings, workspace),
    reviews: visibleValues(ptaasReviews, workspace),
    bundles: visibleValues(evidenceBundles, workspace),
    auditValid: (await recentAuditCheck()).valid,
    mfaEnabled: getMfaState(tenantId).enabled,
    scopeAuthorized: Boolean(getTenantScope(workspace).doc?.include?.length),
    residencyRegion: platformSettings.residency_region,
  };
}

function buildAssessmentFindings(jobId, tenantId, target, profile, probeResult = null, scanFindings = []) {
  const created = nowEpoch();
  const reported = [
    ...synthesizeRawFindings({ target, profile, probeResult, residencyRegion: platformSettings.residency_region }),
    ...(Array.isArray(scanFindings) ? scanFindings : []),
  ];
  const problemOf = (f) => `${f.category}:${f.title}`;
  const known = new Map(Array.from(findings.values())
    .filter((f) => f.tenant_id === tenantId && !f.source_tool && canonicalTarget(f.asset) === canonicalTarget(target))
    .map((f) => [problemOf(f), f]));

  // A scanner may report one problem at several places of the target: that is one finding with several pieces of evidence.
  const rows = [...Map.groupBy(reported, problemOf)].map(([problem, items]) => {
    const existing = known.get(problem);
    return recordFinding(existing, {
      ...items[0],
      fingerprint: existing?.fingerprint ?? sha256Hex(`${tenantId}:${target}:${problem}`).slice(0, 16),
      tenant_id: tenantId,
      job_id: jobId,
      asset: target,
      location: target,
      severity: Object.keys(SLA_DAYS).find((severity) => items.some((item) => item.severity === severity)),
      evidence: [...new Set(items.map((item) => item.evidence))].join('\n'),
    }, created);
  });
  findings.setMany(rows.map((rec) => [rec.fingerprint, rec]));
  return rows.map((rec) => ({ ...rec })); // the job keeps the findings as they were at the time of the scan
}

function findAsset(tenantId, target) {
  return Array.from(assets.values()).find((a) => a.tenant_id === tenantId && canonicalTarget(a.asset) === canonicalTarget(target));
}

/** The visible assets with their findings as they are now. */
function getVisibleAssets(req) {
  const placeOf = (item) => `${item.tenant_id}:${canonicalTarget(item.asset)}`;
  const byPlace = Map.groupBy(visibleValues(findings, req), placeOf);
  return visibleValues(assets, req).map((asset) => {
    const own = byPlace.get(placeOf(asset)) ?? [];
    return { ...asset, finding_count: own.length, open_finding_count: own.filter(isOpenFinding).length, findings: own };
  });
}

/** What the workspace scope, the policy and, where required, the customer's approval allow for this target right now. */
function authorizeTarget(tenantId, target, policyId = null) {
  if (!isActiveTenant(tenants.get(tenantId))) return { allowed: false, reason: 'The workspace is suspended.' };
  const workspaceScope = getTenantScope({ tenant: { tenant_id: tenantId } }).doc;
  const narrowed = policyId
    ? narrowScopeWithPolicy(workspaceScope, policies.get(String(policyId)))
    : { ok: true, scopeDoc: workspaceScope };
  if (!narrowed.ok) return { allowed: false, reason: narrowed.reason };
  const gate = checkScopeGate(target, narrowed.scopeDoc);
  if (!gate.allowed || process.env.ISHASTRA_REQUIRE_APPROVAL !== '1') return { ...gate, scopeDoc: narrowed.scopeDoc };

  const match = findMatchingApproval([...approvals.values()].filter((a) => a.tenant_id === tenantId), { target, scopeDoc: workspaceScope });
  if (!match.approved) return { allowed: false, reason: match.reason, code: 'APPROVAL_REQUIRED' };
  const { targets: include, exclude, allowed_ports, expires_at, methods } = match.approval;
  const approved = narrowScopeWithPolicy(narrowed.scopeDoc, { include, exclude, allowed_ports, expires_at });
  const scopeDoc = approved.ok ? { ...approved.scopeDoc, methods } : null;
  return { ...checkScopeGate(target, scopeDoc), scopeDoc };
}

function recordDenial(tenantId, target, { reason, code }, details = {}) {
  return appendAudit({
    event: code === 'APPROVAL_REQUIRED' ? 'approval_required_denied' : 'scope_gate_denied',
    target,
    reason,
    actor: tenantId,
    tenant_id: tenantId,
    ...details,
  });
}

/** Stops the scans of this instance that lost their authorization and returns their number; the others follow a narrowed scope. */
async function reauthorizeRunningJobs() {
  let stopped = 0;
  for (const [jobId, { controller, scopeDoc }] of runningJobs) {
    const job = jobs.get(jobId);
    const stop = (reason) => controller.abort(new DOMException(reason, 'AbortError'));
    if (controller.signal.aborted) continue;
    if (!job) stop('The workspace was reset.');
    else if (job.state === 'cancelled') stop(job.verdict);
    if (!['queued', 'running'].includes(job?.state)) continue;

    const tenantId = job.tenant_id || DEFAULT_TENANT_ID;
    const auth = authorizeTarget(tenantId, job.target, job.policy_id);
    if (auth.allowed) {
      // The scanner, the network guard and the egress proxy hold this object, so it changes in place.
      for (const key of Object.keys(scopeDoc)) delete scopeDoc[key];
      Object.assign(scopeDoc, auth.scopeDoc);
      continue;
    }
    finishJob(job, 'cancelled', `Stopped: ${auth.reason}`);
    stop(job.verdict);
    stopped += 1;
    await recordDenial(tenantId, job.target, auth, { job: jobId });
  }
  return stopped;
}

function finishJob(job, state, verdict) {
  jobs.set(job.id, Object.assign(job, { state, verdict, updated_at: nowEpoch(), finished_at: nowEpoch() }));
}

// Keeps trying: a job that a database outage leaves "running" would be scanned again after the next restart.
async function saveFailedJob(jobId, reason) {
  for (let job = jobs.get(jobId); job && job.state !== 'cancelled'; job = jobs.get(jobId)) {
    finishJob(job, 'failed', reason);
    const saved = await commitWorkspaceChanges().then(() => true, () => false);
    if (saved || isShuttingDown) return;
    await sleep(3000);
  }
}

async function runPreparedAssessment({ jobId, trigger }) {
  const controller = new AbortController();
  const scopeDoc = {}; // filled in, and kept up to date, by reauthorizeRunningJobs()
  runningJobs.set(jobId, { controller, scopeDoc });
  try {
    if (await reauthorizeRunningJobs()) await commitWorkspaceChanges();
    return await scanAndRecord({ jobId, trigger, scopeDoc, signal: controller.signal });
  } catch (err) {
    void ownDbWrites.run([], () => saveFailedJob(jobId, err?.message || 'Assessment failed'));
    throw err;
  } finally {
    runningJobs.delete(jobId);
  }
}

async function scanAndRecord({ jobId, trigger, scopeDoc, signal }) {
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
  const allowLoopback = isLoopbackAllowed(new URL(targetClean).hostname);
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
  if (dbActive) await flushDbWrites();
  else persistLocalQueueIfConfigured();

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
  if (!signal.aborted && adapterIds.includes('ishastra-http') && validateExternalUrl(targetClean, { allowLoopback }).valid) {
    httpProbe = await runSafeHeaderProbe(targetClean, {
      timeoutMs: 8000,
      allowLoopback,
      scopeDoc,
      followRedirects: true,
      signal,
    });
  }
  if (httpProbe?.mode === 'challenge_blocked') {
    for (const adapterId of adapterIds) {
      if (adapterId === 'ishastra-http') continue;
      scan.runs[adapterId] = {
        state: 'blocked',
        elapsed_ms: 0,
        detail: `Skipped: target returned ${httpProbe.challenge?.provider || 'an anti-bot'} challenge (HTTP ${httpProbe.status_code}); results not scored.`,
      };
    }
  } else if (!signal.aborted) {
    scan = await runAdapterScan(profile, targetClean, adapterIds, ADAPTER_LIST, { scopeDoc, allowLoopback, onBlocked, signal });
  }

  const latest = jobs.get(jobId);
  if (!latest) return { job: { ...runningJob, state: 'cancelled', verdict: 'The workspace was reset.' }, chainHash: null };
  const wasCancelled = signal.aborted || latest.state === 'cancelled';

  const { runs, okCount, hasUnavailable } = evaluateAdapterRuns(profile, httpProbe, ADAPTER_LIST, scan.runs);
  const jobFindings = wasCancelled
    ? []
    : buildAssessmentFindings(jobId, tenantId, targetClean, profile, httpProbe, scan.findings);

  const finalState = wasCancelled ? 'cancelled' : (hasUnavailable ? 'partial' : 'completed');
  const challengeBlocked = httpProbe?.mode === 'challenge_blocked';
  const job = {
    ...runningJob,
    state: finalState,
    clean: false,
    verdict: wasCancelled
      ? (signal.reason?.message || latest.verdict)
      : challengeBlocked
      ? `The target returned a ${httpProbe.challenge?.provider || 'anti-bot'} challenge (HTTP ${httpProbe.status_code}); no headers or findings were scored. Retry later within scope.`
      : hasUnavailable
      ? `${okCount} of ${runs.length} checks gave a full result, with ${jobFindings.length} item(s) for review. The others are listed with their reason.`
      : `All ${runs.length} checks finished, with ${jobFindings.length} item(s) for review.`,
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
    const existing = findAsset(tenantId, targetClean);
    const assetKey = existing?.asset_key ?? sha256Hex(`${tenantId}:${targetClean.toLowerCase()}`).slice(0, 16);
    const types = { mobile: 'mobile', 'cloud-config': 'cloud', ports: 'network' };
    assets.set(assetKey, {
      asset_key: assetKey,
      tenant_id: tenantId,
      asset: targetClean,
      asset_type: profile.startsWith('api') ? 'api' : types[profile] ?? 'web',
      owner: 'unassigned',
      criticality: 'medium',
      tags: [],
      first_seen: nowEpoch(),
      ...existing,
      last_seen: nowEpoch(),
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
      throw httpError(503, 'Audit ledger write failed after assessment; integrity gate tripped.');
    }
  }
  await commitWorkspaceChanges();

  return { job, chainHash };
}

function runAssessmentInBackground(options) {
  setImmediate(() => ownDbWrites.run([], () => runPreparedAssessment(options)
    .catch((err) => console.error(`[JobQueue] Background job ${options.jobId} failed:`, err?.message || err))));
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
  const targetClean = readTarget(target);
  if (!Object.hasOwn(PROFILES, profile)) {
    throw httpError(400, `Unknown profile '${profile}'; choose from ${Object.keys(PROFILES).sort().join(', ')}`);
  }
  if (policyId) {
    const policy = policies.get(String(policyId));
    if (!policy || (!tenant?.admin && policy.tenant_id !== tenantId)) throw httpError(404, 'Unknown policy');
  }
  const auth = authorizeTarget(tenantId, targetClean, policyId);
  if (!auth.allowed) {
    await recordDenial(tenantId, targetClean, auth, policyId ? { policy_id: policyId } : {});
    await commitWorkspaceChanges();
    throw httpError(403, auth.reason, auth.code);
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
    throw httpError(402, `Target limit reached (${entitlements.max_targets}) for this workspace. Ask the platform administrator to raise its tier.`);
  }

  const policyName = policyId || getTenantScope({ tenant: { tenant_id: tenantId } }).source;
  const id = `job_${crypto.randomBytes(6).toString('hex')}`;
  const adapterIds = PROFILES[profile];

  // Record start/queue fail-closed BEFORE creating outbound work
  let startHash;
  try {
    startHash = await appendAuditStrict({
      event: asyncMode ? 'assessment_queued' : 'assessment_started',
      job: id,
      target: targetClean,
      profile,
      policy: policyName,
      trigger,
      actor: tenantId,
      tenant_id: tenantId,
    });
  } catch {
    throw httpError(503, 'Audit logging unavailable; assessment refused fail-closed before outbound connection.');
  }

  const created = nowEpoch();
  const initialJob = {
    id,
    tenant_id: tenantId,
    target: targetClean,
    profile,
    time_budget_s: PROFILE_TIME_BUDGETS[profile] || 30,
    policy: policyName,
    policy_id: policyId || null,
    priority: String(priority || 'normal'),
    state: 'queued',
    attempt: 0,
    clean: false,
    trigger,
    scope_snapshot: auth.scopeDoc,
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
  if (dbActive) await flushDbWrites();
  else persistLocalQueueIfConfigured();

  if (asyncMode) {
    runAssessmentInBackground({ jobId: id, trigger });
    return { job: initialJob, chainHash: startHash, async: true };
  }

  return runPreparedAssessment({ jobId: id, trigger });
}

async function resumeDurableJobsOnStartup() {
  // After a host reboot PostgreSQL may start later than this process.
  while (dbActive && needsReload && !isShuttingDown) {
    await ensureDbHydrated().catch(() => sleep(3000));
  }
  if (replacedScope && computeScopeApprovalHash(replacedScope.doc) !== computeScopeApprovalHash(activeScope.doc)) {
    await appendAudit({ event: 'scope_updated', target: activeScope.doc?.program || 'no scope', source: activeScope.source, actor: 'scope_file', tenant_id: DEFAULT_TENANT_ID });
  }
  await commitWorkspaceChanges(); // saves the scope if the file replaced it
  for (const job of findRecoverableJobs(jobs)) {
    if (Number(job.attempt || 0) >= 3) { // otherwise a job that crashes the process does so after every restart
      finishJob(job, 'failed', `Stopped after ${job.attempt} interrupted attempts.`);
      await commitWorkspaceChanges();
      continue;
    }
    const tenantId = job.tenant_id || DEFAULT_TENANT_ID;
    const auth = authorizeTarget(tenantId, job.target, job.policy_id);
    if (!auth.allowed) {
      finishJob(job, 'cancelled', `Not resumed after a restart: ${auth.reason}`);
      await recordDenial(tenantId, job.target, auth, { job: job.id, actor: 'system_recovery' });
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
        tenant_id: tenantId,
      });
    } catch {
      finishJob(job, 'failed', 'Refused restart recovery fail-closed: audit ledger unavailable.');
      continue;
    }
    runAssessmentInBackground({ jobId: job.id, trigger: job.trigger || 'manual' });
  }
}

const nextScheduledRun = (from) => (scheduleSettings.enabled ? from + SCHEDULE_SECONDS[scheduleSettings.frequency] : null);
const isScheduleDue = () => Boolean(scheduleSettings.enabled && scheduleSettings.next_run_at && nowEpoch() >= scheduleSettings.next_run_at);

async function scanScheduledTargets() {
  const startedAt = nowEpoch();
  scheduleSettings.last_run_at = startedAt;
  scheduleSettings.next_run_at = nextScheduledRun(startedAt);
  await commitWorkspaceChanges(); // before the scans, so that neither the timer nor another instance starts them again

  const adminTenant = tenants.get(DEFAULT_TENANT_ID) || { tenant_id: DEFAULT_TENANT_ID, tier: 'unlimited', admin: true };
  const candidateTargets = new Set();
  const addIfInScope = (target) => {
    const gate = checkScopeGate(target, activeScope.doc);
    if (gate.allowed && validateExternalUrl(target, { allowLoopback: isLoopbackAllowed(gate.host) }).valid) candidateTargets.add(target);
  };
  for (const { tenant_id, asset } of assets.values()) {
    if (tenant_id === DEFAULT_TENANT_ID) addIfInScope(/^https?:\/\//i.test(asset) ? asset : `https://${asset}/`);
  }
  if (candidateTargets.size === 0) {
    const ports = getAllowedPorts(activeScope.doc);
    const port = [443, 80].find((p) => ports.includes(p)) ?? ports[0];
    const scheme = String(port).endsWith('443') ? 'https' : 'http'; // 8443 and the like
    for (const pattern of [activeScope.doc?.include ?? []].flat()) { // a *.domain names no host to scan
      const host = normalizeHostPattern(pattern);
      if (host && !host.startsWith('*.')) addIfInScope(new URL(`${scheme}://${host.includes(':') ? `[${host}]` : host}:${port}/`).href);
    }
  }

  const results = [];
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

  scheduleSettings.last_summary = {
    executed_at: startedAt,
    target_count: candidateTargets.size,
    success_count: results.filter((r) => !r.error).length,
    results,
  };
  await commitWorkspaceChanges();
  return scheduleSettings.last_summary;
}

async function runScheduledScanJob({ onlyIfDue = false } = {}) {
  const locked = await withSchedulerLock(async () => {
    await ensureDbHydrated({ checkRevision: true }); // another instance may just have finished this run
    return onlyIfDue && !isScheduleDue() ? null : scanScheduledTargets();
  });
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
    if (isScheduleDue()) {
      ownDbWrites.run([], () => runScheduledScanJob({ onlyIfDue: true })).catch((err) => console.error('[Schedule] Auto-run error:', err.message));
    }
  }, 60000);
  setInterval(() => { // notices a withdrawal on another instance while no request arrives here
    if (runningJobs.size) ensureDbHydrated({ checkRevision: true }).catch((err) => console.error('[DB] Authorization check failed:', err.message));
  }, 1000);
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
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  if (req.secure || process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  const incomingReqId = String(req.get('x-request-id') || '').trim();
  const safeReqId = /^[a-zA-Z0-9._:-]{1,64}$/.test(incomingReqId) ? incomingReqId : crypto.randomUUID();
  req.requestId = safeReqId;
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
  skip: (req) => req.path === '/health' || req.path === '/ready', // relative to the /api mount point
});
const burstRateLimiter = createRateLimiter({
  windowMs: 60_000,
  max: Number(process.env.ISHASTRA_BURST_LIMIT_MAX || 90),
});
app.use('/api', apiRateLimiter);
app.use('/api/assess', burstRateLimiter);
app.use('/api/auth', burstRateLimiter);
app.use('/api/workspace/reset', burstRateLimiter);

// Loads the workspace on first use and reloads it when another instance has changed it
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
  }
  return next();
});


registerAuthRoutes(app, {
  publicFirebaseConfig,
  isDbActive: () => dbActive,
  configuredApiKey: CONFIGURED_API_KEY,
  requireAuth,
  requirePermission,
  requireMfaIfEnforced,
  isMfaRequired,
  passesMfaCheck,
  getMfaState,
  mfaStates,
  platformSettings,
  appendAudit,
  commitWorkspaceChanges,
  nowEpoch,
  visibleValues,
  getVisibleRecord,
  apiKeys,
  tenants,
  normalizeKeyRole,
  isAdmin,
  sha256Hex,
});


app.get('/api/health', (_req, res) => {
  res.json({
    status: isShuttingDown ? 'draining' : 'healthy',
    service: 'ishastra',
    version: APP_VERSION,
    uptime_seconds: Number(((Date.now() - STARTED_AT) / 1000).toFixed(1)),
  });
});

// Probes come every few seconds, so they share one check of the complete audit log per minute.
let auditCheck = null;
function recentAuditCheck() {
  if (!auditCheck || Date.now() >= auditCheck.reuseUntil) {
    const checkedAt = new Date().toISOString();
    const check = { reuseUntil: Infinity, result: verifyAuditChainAsync().then((result) => ({ ...result, checked_at: checkedAt })) };
    check.result.then(() => { check.reuseUntil = Date.now() + 60_000; }, () => { check.reuseUntil = 0; });
    auditCheck = check;
  }
  return auditCheck.result;
}

app.get('/api/ready', async (_req, res) => {
  let database = !isShuttingDown;
  let chain = { valid: false };
  try {
    database &&= await pingDatabase(3000);
    if (database) {
      await ensureDbHydrated({ checkRevision: true });
      chain = await recentAuditCheck();
    }
  } catch (err) {
    console.error('[Ready] Database check failed:', err?.message || err);
    database = false;
  }
  const ready = database && chain.valid;
  res.status(ready ? 200 : 503).json({
    ready,
    status: isShuttingDown ? 'draining' : ready ? 'ready' : 'degraded',
    database,
    storage: dbActive ? 'postgresql' : 'in-memory',
    cloud_persistence: dbActive,
    cluster_revision: dbActive ? localClusterRev : null,
    audit_chain: chain.valid,
    audit_total_seq: chain.total_seq ?? auditSeq,
    audit_verification_source: chain.source,
    residency_region: platformSettings.residency_region,
  });
});

app.get('/api/settings', requireAuth, (req, res) => {
  res.json({
    ...platformSettings,
    mfa_required: isMfaRequired(),
    mfa_enabled: getMfaState(req.tenant.tenant_id).enabled,
    bs_today_en: formatBikramSambat(new Date(), 'en'),
    bs_today_ne: formatBikramSambat(new Date(), 'ne'),
    available_regions: Array.from(VALID_RESIDENCY_REGIONS),
  });
});

// Switching the MFA requirement off is a privileged action itself.
const requireMfaToRelax = (req, res, next) => (req.body?.mfa_required === false ? requireMfaIfEnforced(req, res, next) : next());

app.patch('/api/settings', requireAuth, requireAdmin, requireMfaToRelax, async (req, res) => {
  const b = req.body || {};
  if (b.mfa_required === true && !isMfaRequired() && !getMfaState(req.tenant.tenant_id).enabled) {
    return res.status(400).json({ detail: 'Enroll TOTP MFA before enabling "Require MFA".' });
  }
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
  if (typeof b.mfa_required === 'boolean') platformSettings.mfa_required = b.mfa_required;
  await appendAudit({ event: 'settings_updated', target: 'platform', residency: platformSettings.residency_region, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ ...platformSettings, mfa_required: isMfaRequired(), mfa_enabled: getMfaState(req.tenant.tenant_id).enabled });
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

app.get('/api/overview', requireAuth, async (req, res) => {
  const tenantId = req.tenant.tenant_id;
  const tenantJobs = visibleValues(jobs, req);
  const tenantFindings = visibleValues(findings, req);
  const tenantAssets = visibleValues(assets, req);
  const tenantPassports = visibleValues(passports, req);
  const tenantPermits = visibleValues(permits, req);
  const targetList = Array.from(new Set(tenantJobs.map((j) => j.target)));
  const totalFindings = tenantFindings.filter(isOpenFinding).length;
  const ctx = await computeComplianceContext(tenantId);
  const nta = evaluateFrameworkCoverage(getFrameworkById('nta-2077'), ctx);
  const nrb = evaluateFrameworkCoverage(getFrameworkById('nrb-crg-2023'), ctx);
  const avgCoverage = Math.round((nta.coverage + nrb.coverage) / 2);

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
    residency_region: platformSettings.residency_region,
    bs_date_en: formatBikramSambat(new Date(), 'en'),
    bs_date_ne: formatBikramSambat(new Date(), 'ne'),
    passports_total: tenantPassports.length,
    passports_verified: verifiedPassports,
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

// Refuses what it cannot read: dropping it would leave an empty list, which opens the default ports.
function readPorts(raw, fallback) {
  const ports = [raw ?? []].flat().map(Number);
  if (ports.some((n) => !Number.isInteger(n) || n < 1 || n > 65535)) {
    throw httpError(400, 'allowed_ports must be whole numbers from 1 to 65535');
  }
  return ports.length ? ports : fallback;
}

function readExpiry(raw) {
  if (!raw) return null;
  const time = Date.parse(String(raw));
  if (!Number.isFinite(time)) throw httpError(400, 'Invalid expires_at timestamp');
  return new Date(time).toISOString();
}

app.post('/api/scope', requireAuth, requirePermission(PERMISSIONS.SCOPE_WRITE), async (req, res) => {
  const b = req.body || {};
  const include = readHostPatterns(b.include, 'include');
  if (include.length === 0) {
    return res.status(400).json({ detail: 'Scope must include at least one authorized host pattern' });
  }
  const exclude = readHostPatterns(b.exclude, 'exclude');
  const allowedPorts = readPorts(b.allowed_ports, [80, 443]);
  const expiresAt = readExpiry(b.expires_at);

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
  const target = readTarget(req.body?.target);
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

app.get('/api/audit/verify', requireAuth, async (req, res) => {
  try {
    const result = await verifyAuditChainAsync();
    const visibleEntries = getVisibleAuditLogs(req);
    res.json({
      valid: result.valid,
      detail: isAdmin(req) ? result.detail : `Verified workspace audit events (${visibleEntries.length}) on unbroken ledger`,
      scope: isAdmin(req) ? 'platform' : 'workspace',
      entries: visibleEntries.length,
      total_seq: isAdmin(req) ? (result.total_seq ?? auditSeq) : visibleEntries.length,
      checkpoint_seq: isAdmin(req) ? (result.checkpoint_seq ?? 0) : 0,
      source: result.source || (dbActive ? 'database' : 'memory'),
    });
  } catch (err) {
    console.error('[Audit] Verification error:', err?.message || err);
    res.status(503).json({ valid: false, detail: 'Audit verification temporarily unavailable' });
  }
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

const runAssessment = async (req, res) => {
  const asyncMode = req.body?.async === true || String(req.query.async || '') === '1';
  const result = await executeAssessmentCore({
    target: req.body?.target,
    profile: String(req.body?.profile || 'quick-evidence'),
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
};

app.get('/api/schedules', requireAuth, (req, res) => {
  const nextRunIso = scheduleSettings.next_run_at ? new Date(scheduleSettings.next_run_at * 1000).toISOString() : null;
  const lastRunIso = scheduleSettings.last_run_at ? new Date(scheduleSettings.last_run_at * 1000).toISOString() : null;
  res.json({
    ...scheduleSettings,
    last_summary: isAdmin(req) ? scheduleSettings.last_summary : null, // names the admin workspace's targets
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
  if (Object.hasOwn(SCHEDULE_SECONDS, frequency)) scheduleSettings.frequency = frequency;
  if (Object.hasOwn(PROFILES, profile)) scheduleSettings.profile = profile;
  scheduleSettings.next_run_at = nextScheduledRun(nowEpoch());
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
});

app.post('/api/ci/gate', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), async (req, res) => {
  const target = String(req.body?.target || '').trim();
  const profile = String(req.body?.profile || 'quick-evidence').trim();
  const failOn = String(req.body?.fail_on || 'high').toLowerCase();

  try {
    if (!Object.hasOwn(CI_THRESHOLDS, failOn)) {
      throw httpError(400, `Unknown fail_on '${failOn}'; choose from ${Object.keys(CI_THRESHOLDS).join(', ')}`);
    }
    const { job, chainHash } = await executeAssessmentCore({
      target,
      profile,
      tenant: req.tenant,
      policyId: req.body?.policy_id,
      priority: 'high',
      trigger: 'ci_gate',
    });

    const { verdict, reason, counts } = evaluateCiGate(job, failOn);

    await appendAudit({
      event: 'ci_gate_evaluated',
      target,
      job_id: job.id,
      passed: verdict === 'pass',
      verdict,
      fail_on: failOn,
      counts,
      actor: req.tenant.tenant_id,
      tenant_id: req.tenant.tenant_id,
    });
    await commitWorkspaceChanges();

    return res.status(verdict === 'pass' ? 200 : 422).json({
      passed: verdict === 'pass',
      exit_code: { pass: 0, fail: 1, inconclusive: 2 }[verdict],
      reason,
      fail_on: failOn,
      target,
      job_id: job.id,
      profile: job.profile,
      state: job.state,
      counts,
      findings_count: job.findings.length,
      findings: job.findings,
      sarif: toSarif(job),
      sarif_url: `/api/assess/${job.id}/sarif`,
      audit_chain_hash: chainHash,
      evaluated_at: new Date().toISOString(),
    });
  } catch (err) {
    if (!err.expose) throw err;
    return res.status(err.status).json({ passed: false, exit_code: 2, detail: err.message });
  }
});

app.get('/api/reports/executive', requireAuth, async (req, res) => {
  const tenantId = isAdmin(req) && req.query.tenant_id ? String(req.query.tenant_id) : req.tenant.tenant_id;
  const tenant = tenants.get(tenantId);
  if (!tenant) return res.status(404).json({ detail: `Unknown workspace '${tenantId}'` });
  const workspace = { tenant }; // carries no admin role, so only this workspace's own records are visible
  const complianceContext = await computeComplianceContext(tenantId);

  const reportData = buildExecutiveReportData({
    tenantId,
    tenantTier: tenant.tier || 'standard',
    jobsList: visibleValues(jobs, workspace),
    findingsList: visibleValues(findings, workspace),
    assetsList: getVisibleAssets(workspace),
    activeScope: getTenantScope(workspace).doc,
    platformSettings,
    scheduleSettings: tenantId === DEFAULT_TENANT_ID ? scheduleSettings : null, // it only scans the admin workspace
    dbActive,
    auditCheck: await recentAuditCheck(),
    lastAuditHash,
    evaluatedFrameworks: COMPLIANCE_FRAMEWORKS.map((fw) => evaluateFrameworkCoverage(fw, complianceContext)),
    mfaEnabled: complianceContext.mfaEnabled,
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
  const providedSig = typeof signature === 'string' ? signature : signature?.hmac_sha256;
  const valid = Boolean(providedSig) && safeEqual(expectedSig, String(providedSig));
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

app.post('/api/assess', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), runAssessment);
app.post('/api/assessments', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), runAssessment);

app.post('/api/assess/:jobId/cancel', requireAuth, async (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  if (!['queued', 'running'].includes(job.state)) {
    return res.status(409).json({ detail: `This assessment is already ${job.state}` });
  }
  finishJob(job, 'cancelled', 'Assessment cancelled by operator request.');
  await reauthorizeRunningJobs(); // stops it at once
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
  let list = getVisibleAssets(req).map(({ findings: _details, ...asset }) => asset);
  if (type && type !== 'all') list = list.filter((a) => a.asset_type === type);
  if (criticality && criticality !== 'all') list = list.filter((a) => (a.criticality || '').toLowerCase() === criticality);
  if (q) list = list.filter((a) => `${a.asset} ${a.owner || ''}`.toLowerCase().includes(q));
  res.json(paginate(list, req.query.page, req.query.page_size || 100));
});

app.post('/api/assets', requireAuth, async (req, res) => {
  const target = readTarget(req.body?.asset || req.body?.url);
  const existing = findAsset(req.tenant.tenant_id, target);
  const { asset_type: type, owner, criticality, tags } = req.body;
  const rec = {
    asset_key: sha256Hex(`${req.tenant.tenant_id}:${target.toLowerCase()}`).slice(0, 16),
    tenant_id: req.tenant.tenant_id,
    asset: target,
    asset_type: 'web',
    owner: 'unassigned',
    criticality: 'medium',
    tags: [],
    first_seen: nowEpoch(),
    last_seen: nowEpoch(),
    ...existing,
    ...(type && { asset_type: String(type).trim() }),
    ...(owner && { owner: String(owner).trim() }),
    ...(criticality && { criticality: String(criticality).trim() }),
    ...(Array.isArray(tags) && { tags }),
  };
  assets.set(rec.asset_key, rec);
  await appendAudit({ event: existing ? 'asset_metadata_updated' : 'asset_registered', target, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(existing ? 200 : 201).json(getVisibleAssets(req).find((a) => a.asset_key === rec.asset_key));
});

app.get('/api/assets/:assetKey', requireAuth, (req, res) => {
  const asset = getVisibleAssets(req).find((a) => a.asset_key === req.params.assetKey);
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
  res.json(getVisibleAssets(req).find((a) => a.asset_key === asset.asset_key));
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
  const changed = [];
  for (const fp of new Set(ids)) {
    const f = getVisibleRecord(findings, req, fp);
    if (f) {
      f.status = status;
      changed.push([fp, f]);
    }
  }
  findings.setMany(changed);
  const updated = changed.length;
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

app.post('/api/policies', requireAuth, requirePermission(PERMISSIONS.POLICY_WRITE), async (req, res) => {
  const body = req.body || {};
  if (body.policy_id !== undefined && String(body.policy_id).trim() !== '') {
    return res.status(400).json({ detail: 'policy_id is generated by the server and cannot be supplied by clients' });
  }
  const id = `pol_${crypto.randomBytes(8).toString('hex')}`;
  if (policies.has(id)) {
    return res.status(409).json({ detail: 'Policy ID collision; please retry' });
  }
  const expiresAt = readExpiry(body.expires_at);
  const cfg = body.config && typeof body.config === 'object' ? body.config : {};
  const allowedPorts = readPorts(body.allowed_ports ?? cfg.allowed_ports, [80, 443]);
  const policy = {
    policy_id: id,
    tenant_id: isAdmin(req) && body.tenant ? String(body.tenant) : req.tenant.tenant_id,
    name: String(body.name || body.program || id).trim(),
    program: String(body.program || body.name || id).trim(),
    tier: String(body.tier || 'standard'),
    description: String(body.description || ''),
    authorized_by: String(body.authorized_by || req.tenant.tenant_id),
    authorization_ref: String(body.authorization_ref || `POL-${id.toUpperCase()}`),
    include: readHostPatterns(body.include ?? cfg.include, 'include'),
    exclude: readHostPatterns(body.exclude ?? cfg.exclude, 'exclude'),
    allowed_ports: allowedPorts,
    ...(expiresAt ? { expires_at: expiresAt } : {}),
    config: cfg,
    status: 'active',
    version: 1,
    created_at: nowEpoch(),
    updated_at: nowEpoch(),
    created_by: req.tenant.tenant_id,
  };
  policies.set(id, policy);
  await appendAudit({ event: 'policy_created', target: id, policy_id: id, name: policy.name, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(201).json(policy);
});

app.get('/api/policies/:policyId', requireAuth, (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  res.json(policy);
});

app.patch('/api/policies/:policyId', requireAuth, requirePermission(PERMISSIONS.POLICY_WRITE), async (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  const b = req.body || {};
  Object.assign(policy, { // reads everything before it changes anything
    allowed_ports: readPorts(b.allowed_ports, policy.allowed_ports),
    expires_at: b.expires_at === undefined ? policy.expires_at : readExpiry(b.expires_at) ?? undefined,
    include: b.include == null ? policy.include : readHostPatterns(b.include, 'include'),
    exclude: b.exclude == null ? policy.exclude : readHostPatterns(b.exclude, 'exclude'),
  });
  if (typeof b.name === 'string') policy.name = b.name.trim();
  if (typeof b.tier === 'string') policy.tier = b.tier.trim();
  if (typeof b.description === 'string') policy.description = b.description;
  if (b.config && typeof b.config === 'object') policy.config = b.config;
  policy.version += 1;
  policy.updated_at = nowEpoch();
  policies.set(policy.policy_id, policy);
  await appendAudit({ event: 'policy_updated', target: policy.policy_id, version: policy.version, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(policy);
});

app.post('/api/policies/:policyId/revoke', requireAuth, requirePermission(PERMISSIONS.POLICY_WRITE), async (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  policy.status = 'revoked';
  policy.updated_at = nowEpoch();
  policies.set(policy.policy_id, policy);
  await appendAudit({ event: 'policy_revoked', target: policy.policy_id, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  const cancelledJobs = await reauthorizeRunningJobs();
  await commitWorkspaceChanges();
  res.json({ policy_id: policy.policy_id, status: policy.status, version: policy.version, cancelled_jobs: cancelledJobs });
});

app.delete('/api/policies/:policyId', requireAuth, requirePermission(PERMISSIONS.POLICY_WRITE), async (req, res) => {
  const policy = getVisibleRecord(policies, req, req.params.policyId);
  if (!policy) return res.status(404).json({ detail: 'Unknown policy' });
  policies.delete(policy.policy_id);
  await appendAudit({ event: 'policy_deleted', target: req.params.policyId, tenant_id: policy.tenant_id, actor: req.tenant.tenant_id });
  const cancelledJobs = await reauthorizeRunningJobs();
  await commitWorkspaceChanges();
  res.json({ policy_id: req.params.policyId, deleted: true, cancelled_jobs: cancelledJobs });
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

app.post('/api/tenants', requireAuth, requireAdmin, async (req, res) => {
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
  await appendAudit({ event: 'tenant_created', target: tenantId, tier: rec.tier, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.status(201).json(rec);
});


app.patch('/api/tenants/:tenantId', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
  const tenant = tenants.get(req.params.tenantId);
  if (!tenant) return res.status(404).json({ detail: 'Workspace not found' });
  if (tenant.admin) return res.status(400).json({ detail: 'The workspace of the platform administrator cannot be changed.' });
  const { tier = tenant.tier, status = tenant.status } = req.body ?? {};
  if (!TIER_ORDER.includes(tier)) return res.status(400).json({ detail: `tier must be one of: ${TIER_ORDER.join(', ')}` });
  if (!['active', 'suspended'].includes(status)) return res.status(400).json({ detail: 'status must be active or suspended' });
  Object.assign(tenant, { tier, status, active: status === 'active' });
  tenants.set(tenant.tenant_id, tenant);
  await appendAudit({ event: 'tenant_updated', target: tenant.tenant_id, tier, status, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges(); // also stops the scans of a suspended workspace
  res.json(tenant);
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

registerOrgRoutes(app, {
  requireAuth,
  isAdmin,
  organizations,
  teams,
  memberships,
  getOrgAccess,
  requireOrgRole,
  slugify,
  nowEpoch,
  appendAudit,
  commitWorkspaceChanges,
});

registerComplianceRoutes(app, {
  appVersion: APP_VERSION,
  requireAuth,
  requirePlanTier,
  isAdmin,
  computeComplianceContext,
  verifyAuditChain,
  getVisibleAuditLogs,
  getLastAuditHash: () => lastAuditHash,
  platformSettings,
  signManifest,
  appendAudit,
  commitWorkspaceChanges,
  visibleValues,
  getVisibleRecord,
  jobs,
  findings,
  getTenantScope,
  evidenceBundles,
  ptaasReviews,
  validReviewStatuses: VALID_REVIEW_STATUSES,
  sha256Hex,
  nowEpoch,
});

registerApprovalRoutes(app, {
  requireAuth,
  requirePermission,
  approvals,
  domainVerifications,
  visibleValues,
  getVisibleRecord,
  getTenantScope,
  appendAudit,
  commitWorkspaceChanges,
});

registerImportRoutes(app, {
  requireAuth,
  findings,
  getVisibleRecord,
  appendAudit,
  commitWorkspaceChanges,
  sha256Hex,
  nowEpoch,
});

registerOpsRoutes(app, {
  requireAuth,
  requireAdmin,
  errorMonitor,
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


registerTrustNetworkRoutes(app, {
  requireAuth,
  requirePlanTier,
  requirePermission,
  visibleValues,
  getVisibleRecord,
  passports,
  permits,
  revokedPermits,
  getTenantScope,
  authorizeTarget,
  recordDenial,
  getMfaState,
  platformSettings,
  validResidencyRegions: VALID_RESIDENCY_REGIONS,
  appendAudit,
  commitWorkspaceChanges,
  isDbActive: () => dbActive,
  trackDbWrite,
  saveRevokedPermit,
  nowEpoch,
});

registerRegulatoryRoutes(app, {
  requireAuth,
  visibleValues,
  getVisibleRecord,
  tenants,
  evidenceBundles,
  incidents,
  computeComplianceContext,
  appendAudit,
  commitWorkspaceChanges,
  nowEpoch,
  auditHmacSecret: AUDIT_HMAC_KEY,
});

app.post('/api/workspace/reset', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
  const own = (record) => (record.tenant_id || DEFAULT_TENANT_ID) === req.tenant.tenant_id;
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
    passports,
    permits,
    approvals,
    domainVerifications,
  ];
  for (const [id, permit] of permits) { // a signed permit outlives its record, so it has to be revoked as well
    if (!own(permit)) continue;
    revokedPermits.add(id);
    if (dbActive) trackDbWrite(saveRevokedPermit(id));
  }
  for (const col of resetCollections) {
    for (const [id, record] of col) if (own(record)) col.delete(id);
  }
  await appendAudit({ event: 'workspace_reset', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ reset: true, cleared: true });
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

app.get('/favicon.ico', (_req, res) => res.sendFile('favicon.ico', { root: PUBLIC_DIR }));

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

const BODY_ERRORS = {
  'entity.parse.failed': 'Invalid JSON request body',
  'entity.too.large': 'Request payload exceeds 2MB limit',
};

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err); // Express then closes the half-sent response
  const status = err?.status >= 400 && err.status < 600 && (err.status < 500 || err.expose) ? err.status : 500;
  const detail = BODY_ERRORS[err?.type] || (err?.expose ? err.message : STATUS_CODES[status]);
  if (status < 500) return res.status(status).json({ detail, ...(err.code ? { code: err.code } : {}) });
  errorMonitor.record(err, {
    source: 'express',
    status,
    route: req?.originalUrl || req?.path || null,
    method: req?.method || null,
    request_id: req?.requestId || null,
    tenant_id: req?.tenant?.tenant_id || null,
  });
  return res.status(status).json({ detail });
});

export { app };

let server = null;
if (!process.env.ISHASTRA_NO_LISTEN) {
  server = app.listen(PORT, HOST, () => {
    console.log(`IshAstra v${APP_VERSION} running on http://${HOST}:${server.address().port}`);
    const ephemeral = [];
    if (!process.env.ISHASTRA_BUNDLE_SECRET) ephemeral.push('ISHASTRA_BUNDLE_SECRET');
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
  const exitCode = signal === 'UNCAUGHT_EXCEPTION' ? 1 : 0; // so that a crash looks like one to the supervisor

  const forceExitTimer = setTimeout(() => {
    console.warn('[IshAstra] Shutdown drain deadline reached; exiting.');
    process.exit(exitCode);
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
  while (pendingDbWrites.size > 0) await Promise.all(pendingDbWrites);
  await closePool();
  clearTimeout(forceExitTimer);
  process.exit(exitCode);
}

if (!process.env.ISHASTRA_NO_LISTEN) {
  process.on('unhandledRejection', (reason) => {
    errorMonitor.record(reason instanceof Error ? reason : new Error(String(reason)), { source: 'unhandledRejection' });
  });
  process.on('uncaughtException', (err) => {
    errorMonitor.record(err, { source: 'uncaughtException' });
    gracefulShutdown('UNCAUGHT_EXCEPTION').catch(() => process.exit(1));
  });
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      gracefulShutdown(signal).catch(() => process.exit(1));
    });
  }
}
