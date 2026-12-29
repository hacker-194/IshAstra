import './lib/env.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { STATUS_CODES } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import express from 'express';
import {
  COMPLIANCE_FRAMEWORKS,
  evaluateFrameworkCoverage,
} from './lib/compliance.js';
import { hasUnsealedSecret, openMfaState, sealMfaState, verifyMfaCode } from './lib/mfa.js';
import {
  checkScopeGate,
  getAllowedPorts,
  isLoopbackAllowed,
  loadScopeFromFile,
  narrowScopeWithPolicy,
  normalizeCidr,
  normalizeHostPattern,
  readHostPatterns,
  readTarget,
} from './lib/scope_gate.js';
import {
  buildRemediationBrief,
  canonicalTarget,
  isOpenFinding,
  recordFinding,
  renderRemediationBriefMarkdown,
} from './lib/findings.js';
import { cidrOverlapsPrivate, createScanLookup, isPrivateOrBlockedHost, readAuthHeaders, runSafeHeaderProbe, runSafeHttpGet, validateExternalUrl } from './lib/ssrf_guard.js';
import { createErrorMonitor } from './lib/error_monitor.js';
import { accessLogMiddleware, createLogger, installConsoleLogger, logSettings } from './lib/logger.js';
import { createMetrics, metricsToken } from './lib/metrics.js';
import { computeScopeApprovalHash, findMatchingApproval } from './lib/approvals.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerComplianceRoutes } from './routes/compliance.js';
import { registerTrustNetworkRoutes } from './routes/trust_network.js';
import { registerApprovalRoutes } from './routes/approvals.js';
import { registerImportRoutes } from './routes/imports.js';
import { registerOpsRoutes } from './routes/ops.js';
import { registerRegulatoryRoutes } from './routes/regulatory_controls.js';
import { runAdapterScan } from './lib/scanner.js';
import { formatBikramSambat } from './public/js/bikram_sambat.js';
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
  findingsFromProbe,
} from './lib/adapters.js';
import {
  API_KEY_ROLES,
  PERMISSIONS,
  TIER_ORDER,
  getEntitlementsForTier,
  getPermissionsForRole,
  hasPermission,
  normalizeKeyRole,
} from './lib/permissions.js';
import { closePool, isDatabaseConfigured, pingDatabase, poolStats } from './src/db/index.ts';
import {
  appendAuditTransactional,
  bumpClusterRevision,
  clearCollection,
  deleteRecord,
  deleteUsers,
  getAllState,
  getClusterRevision,
  loadAllRecords,
  loadAuditChain,
  loadRevokedPermits,
  saveRevokedPermit,
  saveState,
  toStorable,
  holdInstanceLock,
  listRunningInstances,
  takeOverJob,
  tryClaimQueuedJob,
  upsertRecord,
  upsertRecords,
  upsertUser,
  verifyAuditChainFromDb,
  withSchedulerLock,
} from './src/db/store.ts';
import { adminAuth, publicFirebaseConfig } from './src/lib/firebase-admin.ts';
import { envInt, trustProxySetting, validateProductionConfig } from './lib/config.js';
import { isEmailAllowedByPolicy, parseCsvList } from './lib/auth_guard.js';
import { SEVERITIES, buildExecutiveReportData, renderExecutiveReportHtml } from './lib/executive_report.js';
import { findRecoverableJobs, loadLocalQueueSnapshot, resolveQueueFilePath, saveLocalQueueSnapshot } from './lib/job_queue.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');
const SHARED_HEAD = readFileSync(path.join(PUBLIC_DIR, 'partials', 'head.html'), 'utf8').trimEnd();
const BRAND_PATHS = readFileSync(path.join(PUBLIC_DIR, 'partials', 'brand-paths.html'), 'utf8').trimEnd();
const renderPage = (file) => readFileSync(path.join(PUBLIC_DIR, file), 'utf8')
  .replace('<!-- shared-head -->', SHARED_HEAD)
  .replaceAll('<!-- brand-paths -->', BRAND_PATHS);
const PAGES = { index: renderPage('index.html'), verify: renderPage('verify.html') };

const PORT = Number(process.env.PORT || 3000);
const HOST = (process.env.ISHASTRA_API_KEY || '').trim() || isDatabaseConfigured() ? '0.0.0.0' : '127.0.0.1';
const { version: APP_VERSION } = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
const STARTED_AT = Date.now();
const LOG_SETTINGS = logSettings(process.env);
const logger = createLogger({ format: LOG_SETTINGS.format, level: LOG_SETTINGS.level, service: 'ishastra', version: APP_VERSION });
if (LOG_SETTINGS.format === 'json' || LOG_SETTINGS.level !== 'info') installConsoleLogger(logger);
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
const ENTERPRISE = process.env.ISHASTRA_ENTERPRISE === '1';
const CONFIGURED_API_KEY = (process.env.ISHASTRA_API_KEY || '').trim();
const AUDIT_HMAC_KEY = (process.env.ISHASTRA_AUDIT_HMAC_KEY || '').trim();
const BUNDLE_SIGNING_KEY = (process.env.ISHASTRA_BUNDLE_SECRET || '').trim()
  || crypto.randomBytes(32).toString('hex');
const DEFAULT_TENANT_ID = 'admin';

const scanAuthKey = () => Buffer.from(crypto.hkdfSync('sha256', AUDIT_HMAC_KEY, '', 'ishastra-scan-auth', 32));
function sealScanAuth(headers, tenantId) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', scanAuthKey(), iv).setAAD(Buffer.from(tenantId));
  const text = Buffer.concat([cipher.update(JSON.stringify(headers), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), text]).toString('base64url');
}
function openScanAuth(sealed, tenantId) {
  if (!sealed) return null;
  try {
    const data = Buffer.from(sealed, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', scanAuthKey(), data.subarray(0, 12), { authTagLength: 16 })
      .setAAD(Buffer.from(tenantId)).setAuthTag(data.subarray(12, 28));
    const parsed = JSON.parse(decipher.update(data.subarray(28), undefined, 'utf8') + decipher.final('utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}
function redactJob({ auth_sealed: _sealed, ...job }) {
  return job;
}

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

const READ_ONLY_POSTS = new Set([
  '/api/compliance/packs/load',
  '/api/evidence/verify',
  '/api/passports/verify',
  '/api/permits/verify',
  '/api/reports/executive/verify',
  '/api/scope/check',
]);
const VALID_FINDING_STATUSES = new Set(['open', 'in_progress', 'resolved', 'false_positive', 'risk_accepted']);

const VALID_RESIDENCY_REGIONS = new Set(['nepal-onprem', 'airgap', 'india-mumbai', 'singapore', 'indonesia-jakarta']);

const activeScope = loadScopeFromFile(__dirname);
let replacedScope = null;

function scopeFileDecides(stored) {
  if (activeScope.doc && stored.file_hash !== undefined) return stored.file_hash !== activeScope.file_hash;
  return stored.source !== 'runtime-updated';
}

const nowEpoch = () => Math.floor(Date.now() / 1000);
const httpError = (status, message, code) => Object.assign(new Error(message), { status, expose: true, code });
function createTaskQueue() {
  let last = Promise.resolve();
  return (task) => {
    const run = last.then(task);
    last = run.catch(() => {});
    return run;
  };
}

let needsReload = true;
let dbHydratePromise = null;
let changesDuringReload = null;
let localClusterRev = -1;
let isShuttingDown = false;
let activeRequests = 0;
const pendingDbWrites = new Set();
const ownDbWrites = new AsyncLocalStorage();
const currentActor = new AsyncLocalStorage();
const inRevisionQueue = createTaskQueue();
const inAuditQueue = createTaskQueue();
const inSingletonQueue = createTaskQueue();
const dbActive = isDatabaseConfigured();
const dbCollections = new Map();
let lastAuditHash = '0'.repeat(64);
let auditSeq = 0;
let auditCheckpoint = null;
const AUDIT_MEMORY_LIMIT = 5000;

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
    this._inOrder = createTaskQueue();
    dbCollections.set(collectionName, this);
    if (initialEntries) {
      for (const [k, v] of initialEntries) super.set(k, v);
    }
  }
  setRaw(key, value) {
    return super.set(key, value);
  }
  toRow(_key, value) {
    return value;
  }
  fromRow(_key, data) {
    return data;
  }
  _change(applyInMemory, writeToDb) {
    changesDuringReload?.push(applyInMemory);
    if (dbActive) trackDbWrite(this._inOrder(writeToDb));
    applyInMemory();
  }
  set(key, value) {
    this._change(
      () => super.set(key, value),
      () => upsertRecord(this._collection, String(key), this.toRow(String(key), value), { tenantId: value?.tenant_id || DEFAULT_TENANT_ID }),
    );
    return this;
  }
  setMany(entries) {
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
  residency_region: 'nepal-onprem',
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

class MfaStates extends DbMap {
  toRow(tenantId, state) {
    return sealMfaState(state, tenantId, AUDIT_HMAC_KEY);
  }
  fromRow(tenantId, data) {
    return openMfaState(data, tenantId, AUDIT_HMAC_KEY);
  }
}
const mfaStates = new MfaStates('mfa_states');
const emptyMfaState = () => ({
  enabled: false,
  pending_secret: null,
  secret: null,
  recovery_codes_hashed: [],
  enrolled_at: null,
  last_verified_at: null,
  last_code_step: 0,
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
const jobs = new DbMap('jobs');
const assets = new DbMap('assets');
const findings = new DbMap('findings');
const evidenceBundles = new DbMap('evidence_bundles');
const incidents = new DbMap('incidents');
const ptaasReviews = new DbMap('ptaas_reviews');
const auditLogs = [];

const passports = new DbMap('passports');
const permits = new DbMap('permits');
const approvals = new DbMap('approvals');
const domainVerifications = new DbMap('domain_verifications');
const deletedTenants = new DbMap('deleted_tenants');
const revokedPermits = new Set();

const errorMonitor = createErrorMonitor({
  webhookUrl: process.env.ISHASTRA_ERROR_WEBHOOK_URL || '',
  service: 'ishastra',
  version: APP_VERSION,
});

const QUEUE_FILE_PATH = dbActive ? null : resolveQueueFilePath();
const INSTANCE_ID = crypto.randomInt(1, 2 ** 31 - 1);
const runningJobs = new Map();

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
const savedSingletons = new Map();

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
  await reauthorizeRunningJobs();
  if (!dbActive) {
    persistLocalQueueIfConfigured();
    return;
  }
  persistSingletons();
  await flushDbWrites();
  await inRevisionQueue(async () => {
    const rev = await bumpClusterRevision();
    if (rev === localClusterRev + 1) localClusterRev = rev;
  });
}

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
  auditLogs.push(...rows.map(fromAuditRow));
  const newest = rows.at(-1);
  const isSealed = (row) => safeEqual(row.chainHash, computeChainHash(row.prevHash, row.payload, AUDIT_HMAC_KEY));
  if (newest && !isSealed(newest) && !isSealed(rows[0])) {
    throw new Error('ISHASTRA_AUDIT_HMAC_KEY is not the key that sealed the audit log. Put the previous value back; if it is lost, see "Lost audit key" in DEPLOYMENT.md.');
  }
  auditSeq = Number(newest?.seq || 0);
  lastAuditHash = newest?.chainHash || '0'.repeat(64);
}

async function hydrateWorkspaceSnapshot() {
  needsReload = false;
  changesDuringReload = [];
  const readableSecrets = new Set();
  try {
    await Promise.all(pendingDbWrites);
    await inRevisionQueue(async () => { localClusterRev = await getClusterRevision(); });
    const [stateObj, rows, revokedIds] = await Promise.all([
      getAllState(),
      loadAllRecords(),
      loadRevokedPermits(),
      inAuditQueue(reloadAuditLog),
    ]);

    if (stateObj.schedule_settings && !stateObj.schedule_settings.next_run_at) stateObj.schedule_settings.enabled = false;
    const firstLoad = savedSingletons.size === 0;
    for (const [name, value] of Object.entries(singletons)) {
      const changedHere = savedSingletons.has(name) && savedSingletons.get(name) !== JSON.stringify(value);
      if (changedHere) continue;
      savedSingletons.delete(name);
      const stored = stateObj[name];
      if (!stored || typeof stored !== 'object') continue;
      if (firstLoad && value === activeScope) {
        if (scopeFileDecides(stored)) replacedScope = stored;
        else Object.assign(value, stored);
        savedSingletons.set(name, JSON.stringify({ ...value, file_hash: undefined, ...stored }));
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
      } else {
        Map.prototype.clear.call(col);
      }
    }

    const olderMfaState = stateObj.mfa_state;
    if (olderMfaState && typeof olderMfaState === 'object') {
      mfaStates.setRaw(DEFAULT_TENANT_ID, { ...emptyMfaState(), ...olderMfaState });
      if (hasUnsealedSecret(olderMfaState)) readableSecrets.add(DEFAULT_TENANT_ID);
    }
    for (const row of rows) {
      const collection = dbCollections.get(row.collection);
      collection?.setRaw(row.recordId, collection.fromRow(row.recordId, row.data));
      if (collection === mfaStates && hasUnsealedSecret(row.data)) readableSecrets.add(row.recordId);
    }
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
  await ownDbWrites.run([], async () => {
    const sealNow = AUDIT_HMAC_KEY ? [...readableSecrets] : [];
    for (const tenantId of sealNow) mfaStates.set(tenantId, getMfaState(tenantId));
    if (sealNow.includes(DEFAULT_TENANT_ID)) trackDbWrite(saveState('mfa_state', {}));
    if (await reauthorizeRunningJobs() || sealNow.length) await commitWorkspaceChanges();
  });
}

async function ensureDbHydrated({ checkRevision = false } = {}) {
  if (!dbActive) return;
  if (dbHydratePromise) await dbHydratePromise;
  if (!needsReload) {
    if (!checkRevision) return;
    const knownRev = localClusterRev;
    const remoteRev = await getClusterRevision();
    await inRevisionQueue(() => {});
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
    if (committed.prevHash !== lastAuditHash) needsReload = true;
    lastAuditHash = committed.chainHash;
    auditSeq = committed.seq;
    auditLogs.push({ ...committed.payload, prev_hash: committed.prevHash, chain_hash: committed.chainHash });
    evictOldestAuditEntryIfNeeded();
    return committed.chainHash;
  });

  trackDbWrite(runWrite);
  return opts.strict ? runWrite : runWrite.catch(() => lastAuditHash);
}

function appendAuditStrict(entry) {
  return appendAudit(entry, { strict: true });
}

const fromAuditRow = (row) => ({ ...row.payload, prev_hash: row.prevHash, chain_hash: row.chainHash });

async function getVisibleAuditLogs(req) {
  if (isAdmin(req)) return auditLogs;
  const tenantId = req.tenant.tenant_id;
  if (dbActive && auditCheckpoint) return (await loadAuditChain(AUDIT_MEMORY_LIMIT, tenantId)).map(fromAuditRow);
  return auditLogs.filter((entry) => entry.tenant_id === tenantId || entry.actor === tenantId);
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

if (!dbActive) {
  appendAudit({ event: 'server_started', target: 'ishastra', version: APP_VERSION });
}

const isActiveTenant = (tenant) => Boolean(tenant?.active) && tenant.status === 'active';

function accessRefusal(tenant, email = tenant?.owner_email) {
  if (email && !ADMIN_FIREBASE_EMAILS.has(email) && !isEmailAllowedByPolicy(email, process.env).allowed) {
    return `${email} has no access to this server. Ask its administrator for access.`;
  }
  return !tenant || isActiveTenant(tenant) ? null : 'This workspace is suspended. Ask the platform administrator.';
}

const lastRefusals = new Map();
function recordRefusedSignIn(who, reason) {
  if (nowEpoch() - (lastRefusals.get(who) ?? 0) < 3600) return;
  if (lastRefusals.size >= 10_000) lastRefusals.clear();
  lastRefusals.set(who, nowEpoch());
  appendAudit({ event: 'sign_in_refused', target: who, reason, actor: who });
}

const workspaceOfMember = (email) => [...tenants.values()].find((tenant) => Object.hasOwn(tenant.members ?? {}, email));

function isFromThisComputer(req) {
  const host = req.get('host') || '';
  const origin = req.get('origin');
  return /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(host) && (!origin || [`http://${host}`, `https://${host}`].includes(origin));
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
        rec.secret_hash = tokenHash;
        delete rec.secret;
      }
      const keyRole = normalizeKeyRole(rec.role, 'operator');
      if (legacyMatch || nowEpoch() - (rec.last_used || 0) >= 60) {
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
      if (/fetching public keys/i.test(err?.message)) throw err;
      return null;
    }
    if (decoded.firebase?.sign_in_provider !== 'google.com') return { refused: 'Only Google accounts can sign in.', who: decoded.uid };
    const email = decoded.email_verified === true ? String(decoded.email || '').trim().toLowerCase() : '';
    if (!email) return { refused: 'Your account has no verified e-mail address.', who: decoded.uid };
    const team = ADMIN_FIREBASE_EMAILS.has(email) ? undefined : workspaceOfMember(email);
    const tid = ADMIN_FIREBASE_EMAILS.has(email) ? DEFAULT_TENANT_ID : team?.tenant_id ?? `user_${sha256Hex(email).slice(0, 12)}`;
    let tenant = tenants.get(tid);
    const refused = team ? accessRefusal(team, null) : accessRefusal(tenant, email);
    if (refused) return { refused, who: email };
    if (deletedTenants.has(tid)) return { refused: 'Your workspace was deleted. Ask the platform administrator for access.', who: email };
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
    const fbRole = tenant.admin ? 'admin' : team?.members[email] ?? 'approver';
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
  if (!isFromThisComputer(req)) {
    return { refused: 'Without an API key this server answers only its own page on localhost. Set ISHASTRA_API_KEY to use it under another address.', who: 'another website' };
  }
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

function isMfaRequired() {
  return platformSettings.mfa_required || process.env.ISHASTRA_REQUIRE_MFA === '1';
}

async function requireMfaIfEnforced(req, res, next) {
  if (!getMfaState(req.tenant.tenant_id).enabled) {
    if (!isMfaRequired()) return next();
    return res.status(403).json({
      detail: 'MFA enrollment is required before this privileged action. Complete MFA setup first.',
      code: 'mfa_enrollment_required',
    });
  }
  if (await passesMfaCheck(req, res)) return next();
}

async function passesMfaCheck(req, res) {
  const code = String(req.get('x-mfa-code') || req.body?.mfa_code || req.body?.code || '').trim();
  if (!code) {
    res.status(403).json({ detail: 'MFA verification required (provide X-MFA-Code header)', code: 'mfa_code_required' });
    return false;
  }
  const tenantId = req.tenant.tenant_id;
  const state = getMfaState(tenantId);
  const { ok, method, retryAfter, reused } = verifyMfaCode(state, code, req.actorId);
  mfaStates.set(tenantId, state);
  if (method !== 'totp') {
    await appendAudit({ event: ok ? 'mfa_recovery_code_used' : 'mfa_code_rejected', target: tenantId, tenant_id: tenantId, actor: tenantId });
  }
  await commitWorkspaceChanges();
  if (ok) return true;
  if (retryAfter) {
    res.set('Retry-After', String(retryAfter));
    res.status(429).json({ detail: `Too many wrong MFA codes. Try again in ${Math.ceil(retryAfter / 60)} minute(s).`, code: 'mfa_locked' });
  } else {
    const detail = reused
      ? 'That MFA code was already used. Wait until your app shows the next one.'
      : 'That MFA code is not valid. Enter the current 6-digit code or an unused recovery code.';
    res.status(403).json({ detail, code: 'mfa_code_required' });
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

async function computeComplianceContext(tenantId) {
  const workspace = { tenant: { tenant_id: tenantId } };
  return {
    jobs: visibleValues(jobs, workspace).map(redactJob),
    findings: visibleValues(findings, workspace),
    reviews: visibleValues(ptaasReviews, workspace),
    bundles: visibleValues(evidenceBundles, workspace),
    auditValid: (await recentAuditCheck()).valid,
    mfaEnabled: getMfaState(tenantId).enabled,
  };
}

function findingsOfTarget(tenantId, target) {
  return Array.from(findings.values()).filter((f) => f.tenant_id === tenantId && !f.source_tool && canonicalTarget(f.asset) === canonicalTarget(target));
}

function buildAssessmentFindings(jobId, tenantId, target, probeResult = null, scanFindings = []) {
  const created = nowEpoch();
  const reported = [
    ...findingsFromProbe(probeResult).map((f) => ({ check: 'ishastra-http', ...f })),
    ...(Array.isArray(scanFindings) ? scanFindings : []),
  ];
  const problemOf = (f) => `${f.category}:${f.title}`;
  const known = new Map(findingsOfTarget(tenantId, target).map((f) => [problemOf(f), f]));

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
  return rows.map((rec) => ({ ...rec }));
}

const PORT_CHECKS = ['ishastra-tcp', 'nmap'];

function findFixed({ tenant_id: tenantId, target, profile, http_probe: probe, coverage, findings: seen, retest_of: retestOf }) {
  const stillThere = new Set(seen.map((f) => f.fingerprint));
  const ranOk = (id) => coverage.adapters.some((run) => run.adapter === id && run.state === 'ok');
  return findingsOfTarget(tenantId, target).filter((f) => {
    if (stillThere.has(f.fingerprint)) return false;
    const settled = f.fix || ['false_positive', 'risk_accepted'].includes(f.status);
    if (settled && f.fingerprint !== retestOf) return false;
    const before = jobs.get(f.job_id);
    const sameAnswer = Number.isInteger(probe?.status_code) && probe.status_code === before?.http_probe?.status_code
      && [undefined, probe.unknown_page_status].includes(before.http_probe.unknown_page_status);
    if (!before || !(sameAnswer || PORT_CHECKS.includes(f.check))) return false;
    return f.check ? ranOk(f.check) : before.profile === profile && coverage.adapters.every((run) => run.state === 'ok');
  });
}

function recordFixes(job, auditHash) {
  const now = nowEpoch();
  const fixed = job.fixed.map(({ fingerprint }) => findings.get(fingerprint)).filter(Boolean).map((f) => {
    const check = f.check ?? 'all checks of the profile';
    return {
      ...f,
      status: 'resolved',
      verification: 'retest_verified_fixed',
      fix: { check, job_id: job.id, verified_at: now, audit_hash: auditHash },
      retest_history: [...(f.retest_history ?? []), { outcome: 'verified_fixed', check, job_id: job.id, retested_at: now }],
      updated_at: now,
    };
  });
  findings.setMany(fixed.map((f) => [f.fingerprint, f]));
}

function describeRetest({ retest_of: fingerprint, fixed, findings: seen, http_probe: probe }) {
  const { title, check } = findings.get(fingerprint) ?? {};
  if (fixed.some((f) => f.fingerprint === fingerprint)) return `Fixed: "${title}" was not found again.`;
  if (seen.some((f) => f.fingerprint === fingerprint)) return `Still there: "${title}" was found again.`;
  return `Not decided: "${title}" was not found, but ${check ?? 'a check'} did not run in full or the target answers differently than before (${probe?.status_code ? `HTTP ${probe.status_code}, and ${probe.unknown_page_status ? `HTTP ${probe.unknown_page_status}` : 'no answer'} for a page that does not exist` : 'no answer'}).`;
}

function findAsset(tenantId, target) {
  return Array.from(assets.values()).find((a) => a.tenant_id === tenantId && canonicalTarget(a.asset) === canonicalTarget(target));
}

function getVisibleAssets(req) {
  const placeOf = (item) => `${item.tenant_id}:${canonicalTarget(item.asset)}`;
  const byPlace = Map.groupBy(visibleValues(findings, req), placeOf);
  return visibleValues(assets, req).map((asset) => {
    const own = byPlace.get(placeOf(asset)) ?? [];
    return { ...asset, finding_count: own.length, open_finding_count: own.filter(isOpenFinding).length, findings: own };
  });
}

const workspaceName = (tenantId) => (tenantId === DEFAULT_TENANT_ID ? platformSettings.org_name : tenants.get(tenantId)?.name) || tenantId;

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

async function reauthorizeRunningJobs() {
  let stopped = 0;
  for (const [jobId, { controller, scopeDoc, scanned }] of runningJobs) {
    const job = jobs.get(jobId);
    const stop = (reason) => controller.abort(new DOMException(reason, 'AbortError'));
    if (scanned || controller.signal.aborted) continue;
    if (!job) stop('The workspace was reset.');
    else if (job.state === 'cancelled') stop(job.verdict);
    if (!['queued', 'running'].includes(job?.state)) continue;

    const tenantId = job.tenant_id || DEFAULT_TENANT_ID;
    const auth = authorizeTarget(tenantId, job.target, job.policy_id);
    if (auth.allowed) {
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

async function saveFailedJob(jobId, reason) {
  for (let job = jobs.get(jobId); job && job.state !== 'cancelled'; job = jobs.get(jobId)) {
    finishJob(job, 'failed', reason);
    const saved = await commitWorkspaceChanges().then(() => true, () => false);
    if (saved || isShuttingDown) return;
    await sleep(3000);
  }
}

const MAX_SCANS = envInt('ISHASTRA_MAX_SCANS', 12, 1, 64);
const MAX_SCANS_PER_WORKSPACE = envInt('ISHASTRA_MAX_SCANS_PER_WORKSPACE', 4, 1, MAX_SCANS);
const MAX_WAITING_PER_WORKSPACE = envInt('ISHASTRA_MAX_WAITING_PER_WORKSPACE', 100, 1, 10000);
const scansInProgress = [];
const waitingScans = [];
const startingScans = new Set();

function startWaitingScans() {
  for (const next of [...waitingScans]) {
    if (scansInProgress.length >= MAX_SCANS) return;
    if (scansInProgress.filter((id) => id === next.tenantId).length >= MAX_SCANS_PER_WORKSPACE) continue;
    waitingScans.splice(waitingScans.indexOf(next), 1);
    scansInProgress.push(next.tenantId);
    next.start();
  }
}

function takeScanTurn(tenantId) {
  return new Promise((start) => {
    waitingScans.push({ tenantId, start });
    startWaitingScans();
  });
}

function endScanTurn(tenantId) {
  scansInProgress.splice(scansInProgress.indexOf(tenantId), 1);
  if (!isShuttingDown) startWaitingScans();
}

async function runPreparedAssessment(options) {
  const tenantId = jobs.get(options.jobId)?.tenant_id;
  await takeScanTurn(tenantId);
  try {
    return await runAssessmentNow(options);
  } finally {
    endScanTurn(tenantId);
  }
}

async function runAssessmentNow({ jobId, trigger }) {
  const controller = new AbortController();
  const scopeDoc = {};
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
    return { job: existing ?? { id: jobId, state: 'cancelled', verdict: 'The workspace was reset.', findings: [] }, chainHash: null };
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
    verdict: 'The scan is running.',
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

  const dnsLookup = createScanLookup();
  let httpProbe = null;
  let scan = { runs: {}, findings: [] };
  const authHeaders = openScanAuth(existing.auth_sealed, tenantId);
  const authOpts = authHeaders ? { headers: authHeaders } : {};
  if (!signal.aborted && adapterIds.includes('ishastra-http') && validateExternalUrl(targetClean, { allowLoopback }).valid) {
    httpProbe = await runSafeHeaderProbe(targetClean, {
      timeoutMs: 8000,
      allowLoopback,
      scopeDoc,
      followRedirects: true,
      signal,
      dnsLookup,
      ...authOpts,
    });
  }
  if (httpProbe?.mode === 'live_checked') {
    const unknown = await runSafeHttpGet(new URL(`/${crypto.randomUUID()}`, httpProbe.target).href, { timeoutMs: 5000, maxBytes: 4096, allowLoopback, scopeDoc, signal, dnsLookup, ...authOpts });
    httpProbe.unknown_page_status = unknown.ok ? unknown.status : null;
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
    const revisit = findingsOfTarget(tenantId, targetClean)
      .filter((f) => f.check === 'ishastra-crawl' && f.cwe === 'CWE-548')
      .flatMap((f) => f.evidence.match(/https?:\/\/[^\s,]+/g) ?? [])
      .map((link) => link.replace(/\.$/, ''));
    scan = await runAdapterScan(profile, targetClean, adapterIds, ADAPTER_LIST, { scopeDoc, allowLoopback, onBlocked, signal, dnsLookup, revisit, ...authOpts });
  }

  const latest = jobs.get(jobId);
  if (!latest) return { job: { ...runningJob, state: 'cancelled', verdict: 'The workspace was reset.' }, chainHash: null };
  const wasCancelled = signal.aborted || latest.state === 'cancelled';
  runningJobs.get(jobId).scanned = true;

  const { runs, okCount, hasUnavailable } = evaluateAdapterRuns(profile, httpProbe, ADAPTER_LIST, scan.runs);
  const jobFindings = wasCancelled
    ? []
    : buildAssessmentFindings(jobId, tenantId, targetClean, httpProbe, scan.findings);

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
  job.fixed = wasCancelled ? [] : findFixed(job).map(({ fingerprint, title }) => ({ fingerprint, title }));
  if (job.fixed.length) job.verdict += ` ${job.fixed.length} earlier finding(s) fixed.`;
  if (job.retest_of && !wasCancelled) job.verdict = `${describeRetest(job)} ${job.verdict}`;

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
        fixed: job.fixed.map((f) => f.fingerprint),
        probe_mode: httpProbe?.mode || null,
        actor: tenantId,
        tenant_id: tenantId,
      });
    } catch {
      throw httpError(503, 'The audit log could not record the result, so this assessment failed.');
    }
    recordFixes(job, chainHash);
  }
  if (jobs.has(jobId)) jobs.set(jobId, job);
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
  trigger = 'manual',
  asyncMode = false,
  retestOf = null,
  authHeaders: rawAuthHeaders = null,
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
  let authHeaders = null;
  if (rawAuthHeaders !== null && rawAuthHeaders !== undefined) {
    const parsed = readAuthHeaders(rawAuthHeaders);
    if (parsed?.error) throw httpError(400, parsed.error);
    authHeaders = parsed?.headers ?? null;
  } else if (retestOf) {
    const original = jobs.get(findings.get(retestOf)?.job_id);
    authHeaders = openScanAuth(original?.auth_sealed, original?.tenant_id || tenantId);
  }

  const isOwn = (scan) => scan.tenantId === tenantId;
  const starting = [...startingScans].filter(isOwn);
  if (trigger !== 'scheduled' && waitingScans.filter(isOwn).length + starting.length >= MAX_WAITING_PER_WORKSPACE) {
    throw httpError(429, `${MAX_WAITING_PER_WORKSPACE} assessments of this workspace are waiting already. Try again when some have finished.`);
  }

  const entitlements = getEntitlementsForTier(tenant?.tier || 'unlimited');
  const existingTargets = new Set([
    ...Array.from(jobs.values()).filter((j) => tenant?.admin || j.tenant_id === tenantId),
    ...starting,
  ].map((scan) => scan.target));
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

  const reserved = { tenantId, target: targetClean };
  startingScans.add(reserved);
  let startHash;
  try {
    startHash = await appendAuditStrict({
      event: asyncMode ? 'assessment_queued' : 'assessment_started',
      job: id,
      target: targetClean,
      profile,
      policy: policyName,
      trigger,
      authenticated: Boolean(authHeaders),
      actor: tenantId,
      tenant_id: tenantId,
    });
  } catch {
    throw httpError(503, 'The audit log is not available, so the assessment was not started.');
  } finally {
    startingScans.delete(reserved);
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
    state: 'queued',
    runner: INSTANCE_ID,
    attempt: 0,
    clean: false,
    trigger,
    retest_of: retestOf,
    authenticated: Boolean(authHeaders),
    auth_sealed: authHeaders ? sealScanAuth(authHeaders, tenantId) : null,
    scope_snapshot: auth.scopeDoc,
    verdict: 'Waiting to start.',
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
  if (dbActive) await commitWorkspaceChanges();
  else persistLocalQueueIfConfigured();

  if (asyncMode) {
    runAssessmentInBackground({ jobId: id, trigger });
    return { job: redactJob(initialJob), chainHash: startHash, async: true };
  }

  const result = await runPreparedAssessment({ jobId: id, trigger });
  return { ...result, job: redactJob(result.job) };
}

async function resumeDurableJobsOnStartup() {
  while (dbActive && needsReload && !isShuttingDown) {
    await ensureDbHydrated().catch(() => sleep(3000));
  }
  if (replacedScope && computeScopeApprovalHash(replacedScope.doc) !== computeScopeApprovalHash(activeScope.doc)) {
    await appendAudit({ event: 'scope_updated', target: activeScope.doc?.program || 'no scope', source: activeScope.source, actor: 'scope_file', tenant_id: DEFAULT_TENANT_ID });
  }
  await commitWorkspaceChanges();
  await resumeAbandonedJobs({ atStartup: true });
}

let missingServers = new Set();

async function resumeAbandonedJobs({ atStartup = false } = {}) {
  await holdInstanceLock(INSTANCE_ID);
  const running = await listRunningInstances();
  const abandoned = findRecoverableJobs(jobs).filter(({ runner }) => runner !== INSTANCE_ID && !running.has(runner));
  const missingBefore = missingServers;
  missingServers = new Set(abandoned.map(({ runner }) => runner));
  for (const job of abandoned) {
    if (!atStartup && !missingBefore.has(job.runner)) continue;
    if (!await takeOverJob(job.id, job.runner, INSTANCE_ID)) continue;
    jobs.set(job.id, Object.assign(job, { runner: INSTANCE_ID, state: 'queued' }));
    if (Number(job.attempt || 0) >= 3) {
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
      finishJob(job, 'failed', 'Not resumed after a restart: the audit log is not available.');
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
  await commitWorkspaceChanges();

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
    const scheme = port === 443 ? 'https' : 'http';
    for (const pattern of [activeScope.doc?.include ?? []].flat()) {
      const host = normalizeHostPattern(pattern);
      if (host && !host.startsWith('*.')) addIfInScope(new URL(`${scheme}://${host.includes(':') ? `[${host}]` : host}:${port}/`).href);
    }
  }

  const results = await Promise.all([...candidateTargets].map(async (target) => {
    try {
      const { job } = await executeAssessmentCore({
        target,
        profile: scheduleSettings.profile || 'quick-evidence',
        tenant: adminTenant,
        trigger: 'scheduled',
      });
      return { target, job_id: job.id, status: job.state, findings: job.findings.length };
    } catch (err) {
      return { target, error: err.message };
    }
  }));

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
    await ensureDbHydrated({ checkRevision: true });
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
  setInterval(() => {
    if (!dbActive || isShuttingDown) return;
    ownDbWrites.run([], async () => {
      await ensureDbHydrated({ checkRevision: true });
      await resumeAbandonedJobs();
    }).catch((err) => console.error('[JobQueue] Looking for abandoned jobs failed:', err.message));
  }, 60000);
  setInterval(() => {
    if (runningJobs.size) ensureDbHydrated({ checkRevision: true }).catch((err) => console.error('[DB] Authorization check failed:', err.message));
  }, 1000);
}

const app = express();
app.set('trust proxy', trustProxySetting(process.env));
app.disable('x-powered-by');
app.use(['/api/imports', '/api/evidence/verify', '/api/reports/executive/verify'], express.json({ limit: '2mb' }));
app.use(express.json({ limit: '100kb' }));

const METRICS_TOKEN = metricsToken(process.env);
const metrics = METRICS_TOKEN ? createMetrics({
  version: APP_VERSION,
  gauges: () => {
    const db = poolStats();
    return {
      ishastra_scan_jobs_running: { help: 'Scans running on this instance.', value: runningJobs.size },
      ishastra_errors_recorded_total: { type: 'counter', help: 'Server errors recorded since start.', value: errorMonitor.list({ limit: 1 }).total_recorded },
      ishastra_shutting_down: { help: '1 while the server drains for a stop.', value: isShuttingDown ? 1 : 0 },
      ishastra_storage_database: { help: '1 when PostgreSQL keeps the data, 0 for in-memory storage.', value: dbActive ? 1 : 0 },
      ...(db ? {
        ishastra_db_pool_connections: { help: 'Open PostgreSQL connections in the pool.', value: db.total },
        ishastra_db_pool_idle: { help: 'Idle PostgreSQL connections in the pool.', value: db.idle },
        ishastra_db_pool_waiting: { help: 'Queries waiting for a free PostgreSQL connection.', value: db.waiting },
      } : {}),
    };
  },
}) : null;
if (metrics) app.use(metrics.middleware);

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
  if (/^\/api\//i.test(req.path)) {
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});
if (LOG_SETTINGS.accessLog) app.use(accessLogMiddleware(logger));

// Prometheus scrape endpoint: 404 unless ISHASTRA_METRICS_TOKEN is set, then bearer-token only.
app.get('/metrics', metrics ? metrics.handler(METRICS_TOKEN) : (_req, res) => res.status(404).json({ detail: 'Not found' }));

const apiRateLimiter = createRateLimiter({
  windowMs: 60_000,
  max: Number(process.env.ISHASTRA_RATE_LIMIT_MAX || 300),
  skip: (req) => req.path === '/health' || req.path === '/ready',
});
const burstRateLimiter = createRateLimiter({
  windowMs: 60_000,
  max: Number(process.env.ISHASTRA_BURST_LIMIT_MAX || 90),
  skip: (req) => req.method === 'GET',
});
app.use('/api', apiRateLimiter);
app.use('/api/assess', burstRateLimiter);
app.use('/api/imports', burstRateLimiter);
app.use('/api/auth', burstRateLimiter);
app.use('/api/workspace/reset', burstRateLimiter);

app.use('/api', async (req, res, next) => {
  if (!['/health', '/ready', '/auth/client-config'].includes(req.path)) {
    try {
      await ensureDbHydrated({ checkRevision: true });
    } catch (err) {
      console.error('[DB] Hydration failed:', err?.message || err);
      return res.status(503).json({ detail: 'Database temporarily unavailable. Please try again shortly.' });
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

const requireMfaToRelax = (req, res, next) => (platformSettings.mfa_required && req.body?.mfa_required === false ? requireMfaIfEnforced(req, res, next) : next());

app.patch('/api/settings', requireAuth, requireAdmin, requireMfaToRelax, async (req, res) => {
  const b = req.body || {};
  if (b.mfa_required === true && !isMfaRequired() && !getMfaState(req.tenant.tenant_id).enabled) {
    return res.status(400).json({ detail: 'Enroll TOTP MFA before enabling "Require MFA".' });
  }
  if (typeof b.org_name === 'string' && b.org_name.trim()) platformSettings.org_name = b.org_name.trim().slice(0, 120);
  if (VALID_RESIDENCY_REGIONS.has(b.residency_region)) platformSettings.residency_region = b.residency_region;
  if (typeof b.mfa_required === 'boolean') platformSettings.mfa_required = b.mfa_required;
  await appendAudit({ event: 'settings_updated', target: 'platform', residency: platformSettings.residency_region, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ ...platformSettings, mfa_required: isMfaRequired(), mfa_enabled: getMfaState(req.tenant.tenant_id).enabled });
});

app.get('/api/trust', requireAuth, (_req, res) => {
  res.json({
    product: 'IshAstra',
    product_ne: 'इशअस्त्र',
    version: APP_VERSION,
    residency_region: platformSettings.residency_region,
    proves: [
      'Default-deny written authorization scope check before every assessment job',
      'Tamper-evident hash-chained audit trail with live verification',
      'SHA-256 pinned, HMAC-signed evidence bundle integrity via offline verifier',
      'Built-in RFC 6238 TOTP MFA & hashed recovery codes',
      'Results of independent reviewers, signed when they are recorded',
      'A fix, only when a new check no longer finds the problem, with a signed proof that anybody can check',
      `Which records support which clause of ${COMPLIANCE_FRAMEWORKS.length} regulations and standards, each with its source`,
    ],
    does_not_prove: [
      'Independent third-party penetration test of IshAstra',
      'SOC 2 Type II, ISO/IEC 27001, or PCI DSS certification (none issued yet)',
      'Acceptance by a regulator',
      'Local provider licensing (e.g. Singapore CSRO, Malaysia NACSA, India CERT-In empanelment)',
      'Zero compromise outside assessed targets or prior to deployment',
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
  const activePermits = tenantPermits.filter((p) => p.status === 'active' && !revokedPermits.has(p.id) && p.valid_until >= nowEpoch()).length;
  const verifiedPassports = tenantPassports.filter((p) => p.score >= 70).length;

  res.json({
    tenant_id: tenantId,
    tier: req.tenant.tier,
    is_admin: isAdmin(req),
    enterprise: ENTERPRISE,
    total_jobs: tenantJobs.length,
    total_findings: totalFindings,
    targets: targetList.slice(0, 10),
    total_targets: Math.max(targetList.length, tenantAssets.length),
    total_tenants: isAdmin(req) ? tenants.size : 1,
    audit_events: (await getVisibleAuditLogs(req)).length,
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
      detail: 'No scope is recorded, so every scan is refused.',
    });
  }
  const d = scope.doc;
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
    allowed_ports: Array.isArray(d.allowed_ports) ? d.allowed_ports : [80, 443],
    residency_region: d.residency_region || platformSettings.residency_region,
    expires_at: d.expires_at || null,
  });
});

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

app.post('/api/scope', requireAuth, requirePermission(PERMISSIONS.SCOPE_WRITE), requireMfaIfEnforced, async (req, res) => {
  const b = req.body || {};
  const include = readHostPatterns(b.include, 'include');
  if (include.length === 0) {
    return res.status(400).json({ detail: 'Scope must include at least one authorized host pattern' });
  }
  const internal = include.find((pattern) => {
    const cidr = normalizeCidr(pattern);
    if (cidr) return cidrOverlapsPrivate(cidr);
    const host = pattern.replace(/^\*\./, '');
    return isPrivateOrBlockedHost(host, { allowLoopback: isLoopbackAllowed(host) });
  });
  if (internal) {
    return res.status(400).json({ detail: `include: '${internal}' is a private address. IshAstra checks only what is reachable on the public internet.` });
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

app.get('/api/audit', requireAuth, async (req, res) => {
  const limit = Math.min(500, Math.max(1, Number(req.query.limit) || 100));
  const q = String(req.query.q || '').trim().toLowerCase();
  const eventFilter = String(req.query.event || '').trim().toLowerCase();
  let filtered = await getVisibleAuditLogs(req);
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
    const result = await (isAdmin(req) ? verifyAuditChainAsync() : recentAuditCheck());
    const visibleEntries = await getVisibleAuditLogs(req);
    res.json({
      valid: result.valid,
      detail: isAdmin(req) ? result.detail : `The audit log ${result.valid ? 'is intact' : 'failed its integrity check'}`,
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

app.get('/api/audit/export', requireAuth, async (req, res) => {
  const format = String(req.query.format || 'ndjson').trim().toLowerCase();
  const limit = Math.min(2000, Math.max(1, Number(req.query.limit) || 500));
  const slice = (await getVisibleAuditLogs(req)).slice(-limit);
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
  let list = visibleValues(jobs, req).reverse().map(redactJob);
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
    trigger: 'manual',
    asyncMode,
    authHeaders: req.body?.auth_headers,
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
    last_summary: isAdmin(req) ? scheduleSettings.last_summary : null,
    next_run_iso: nextRunIso,
    last_run_iso: lastRunIso,
    residency_region: platformSettings.residency_region,
    storage_engine: dbActive ? 'PostgreSQL' : 'In-memory (development only)',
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

app.post('/api/schedules/run', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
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
      trigger: 'ci_gate',
      authHeaders: req.body?.auth_headers,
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

async function sendExecutiveReport(req, res, tenantId, records) {
  const tenant = tenants.get(tenantId);
  if (!tenant) return res.status(404).json({ detail: `Unknown workspace '${tenantId}'` });
  const workspace = { tenant };
  const complianceContext = await computeComplianceContext(tenantId);

  const reportData = buildExecutiveReportData({
    tenantId,
    workspaceName: workspaceName(tenantId),
    tenantTier: tenant.tier || 'standard',
    assetsList: getVisibleAssets(workspace),
    activeScope: getTenantScope(workspace).doc,
    platformSettings,
    dbActive,
    auditCheck: await recentAuditCheck(),
    lastAuditHash,
    evaluatedFrameworks: COMPLIANCE_FRAMEWORKS.map((fw) => evaluateFrameworkCoverage(fw, complianceContext)),
    mfaEnabled: complianceContext.mfaEnabled,
    version: APP_VERSION,
    signFn: (payload) => signManifest(payload),
    ...records(workspace),
  });

  const wantsHtml = req.query.format === 'html' || (req.headers.accept && req.headers.accept.includes('text/html') && req.query.format !== 'json');
  if (wantsHtml) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.send(renderExecutiveReportHtml(reportData));
  }
  return res.json(reportData);
}

app.get('/api/reports/executive', requireAuth, (req, res) => {
  const tenantId = isAdmin(req) && req.query.tenant_id ? String(req.query.tenant_id) : req.tenant.tenant_id;
  return sendExecutiveReport(req, res, tenantId, (workspace) => ({
    jobsList: visibleValues(jobs, workspace).map(redactJob),
    findingsList: visibleValues(findings, workspace),
    scheduleSettings: tenantId === DEFAULT_TENANT_ID ? scheduleSettings : null,
  }));
});

app.post('/api/reports/executive/verify', (req, res) => {
  const incoming = req.body?.report || req.body;
  if (!incoming || typeof incoming !== 'object' || !incoming.signature || !incoming.report_id) {
    return res.status(400).json({ valid: false, detail: 'Executive report JSON must include report_id and signature' });
  }
  const { signature, signature_algorithm: _alg, ...payload } = incoming;
  const providedSig = typeof signature === 'string' ? signature : signature?.hmac_sha256;
  let valid = false;
  try {
    valid = Boolean(providedSig) && safeEqual(signManifest(payload), String(providedSig));
  } catch {
  }
  res.json({
    valid,
    report_id: incoming.report_id,
    algorithm: 'HMAC-SHA256',
    checked_at: new Date().toISOString(),
    detail: valid
      ? 'The signature of the report is valid.'
      : 'This is not a report of this installation, or it was changed.',
  });
});

app.get('/api/assess/:jobId', requireAuth, (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  res.json(redactJob(job));
});

app.post('/api/assess', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), runAssessment);

const MAX_BATCH_TARGETS = 50;
app.post('/api/assess/batch', requireAuth, requirePermission(PERMISSIONS.ASSESS_RUN), async (req, res) => {
  const b = req.body || {};
  const profile = String(b.profile || 'quick-evidence').trim();
  if (!Object.hasOwn(PROFILES, profile)) {
    throw httpError(400, `Unknown profile '${profile}'; choose from ${Object.keys(PROFILES).sort().join(', ')}`);
  }
  const rawTargets = Array.isArray(b.targets) ? b.targets : String(b.targets || '').split(/\r?\n/);
  const targets = [...new Set(rawTargets.map((item) => String(item ?? '').trim()).filter((item) => item && !item.startsWith('#')))];
  if (!targets.length) throw httpError(400, 'targets must name at least one target URL');
  if (targets.length > MAX_BATCH_TARGETS) throw httpError(400, `At most ${MAX_BATCH_TARGETS} targets are allowed in one batch`);
  const authCheck = readAuthHeaders(b.auth_headers);
  if (authCheck?.error) throw httpError(400, authCheck.error);
  const asyncMode = b.async === true || String(req.query.async || '') === '1';
  const results = [];
  for (const target of targets) {
    try {
      const { job } = await executeAssessmentCore({
        target,
        profile,
        tenant: req.tenant,
        policyId: b.policy_id,
        trigger: 'manual',
        asyncMode,
        authHeaders: b.auth_headers,
      });
      results.push({ target, job_id: job.id, state: job.state });
    } catch (err) {
      if (!err.expose) throw err;
      results.push({ target, status: err.status, error: err.message, code: err.code });
    }
  }
  const started = results.filter((item) => item.job_id).length;
  await appendAudit({
    event: 'batch_assessment_started',
    target_count: targets.length,
    started,
    failed: results.length - started,
    profile,
    actor: req.tenant.tenant_id,
    tenant_id: req.tenant.tenant_id,
  });
  await commitWorkspaceChanges();
  return res.status(asyncMode ? 202 : 201).json({
    async: asyncMode,
    profile,
    started,
    failed: results.length - started,
    results,
  });
});

app.post('/api/assess/:jobId/cancel', requireAuth, async (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  const scanned = runningJobs.get(job.id)?.scanned;
  if (scanned || !['queued', 'running'].includes(job.state)) {
    return res.status(409).json({ detail: `This assessment is already ${scanned ? 'finished' : job.state}` });
  }
  finishJob(job, 'cancelled', 'Assessment cancelled by operator request.');
  await reauthorizeRunningJobs();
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

app.get('/api/assess/:jobId/report', requireAuth, (req, res) => {
  const job = getVisibleRecord(jobs, req, req.params.jobId);
  if (!job) return res.status(404).json({ detail: 'Unknown assessment job' });
  return sendExecutiveReport(req, res, job.tenant_id, () => ({ jobsList: [redactJob(job)], findingsList: job.findings || [], scheduleSettings: null }));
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

const ASSET_TYPES = new Set(['web', 'api', 'mobile', 'cloud', 'network']);
const ASSET_CRITICALITIES = new Set(['critical', 'high', 'medium', 'low']);
const MAX_OWNER_LENGTH = 120;
const MAX_TAGS = 20;
const MAX_TAG_LENGTH = 64;
function readAssetFields(body) {
  const { asset_type: type, owner, criticality, tags } = body || {};
  if (type !== undefined && !ASSET_TYPES.has(String(type).trim().toLowerCase())) {
    throw httpError(400, `asset_type must be one of: ${[...ASSET_TYPES].join(', ')}`);
  }
  if (criticality !== undefined && !ASSET_CRITICALITIES.has(String(criticality).trim().toLowerCase())) {
    throw httpError(400, `criticality must be one of: ${[...ASSET_CRITICALITIES].join(', ')}`);
  }
  if (owner !== undefined && (typeof owner !== 'string' || owner.trim().length > MAX_OWNER_LENGTH)) {
    throw httpError(400, `owner must be text of at most ${MAX_OWNER_LENGTH} characters`);
  }
  if (tags !== undefined && (!Array.isArray(tags) || tags.length > MAX_TAGS
    || tags.some((tag) => typeof tag !== 'string' || !tag.trim() || tag.trim().length > MAX_TAG_LENGTH))) {
    throw httpError(400, `tags must be a list of at most ${MAX_TAGS} words of at most ${MAX_TAG_LENGTH} characters`);
  }
  return {
    type: type === undefined ? undefined : String(type).trim().toLowerCase(),
    criticality: criticality === undefined ? undefined : String(criticality).trim().toLowerCase(),
    owner: owner === undefined ? undefined : owner.trim(),
    tags: tags === undefined ? undefined : [...new Set(tags.map((tag) => tag.trim()))],
  };
}

app.post('/api/assets', requireAuth, async (req, res) => {
  const target = readTarget(req.body?.asset || req.body?.url);
  const existing = findAsset(req.tenant.tenant_id, target);
  const { type, owner, criticality, tags } = readAssetFields(req.body);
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
    ...(type && { asset_type: type }),
    ...(owner && { owner }),
    ...(criticality && { criticality }),
    ...(tags && { tags }),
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
  const { owner, criticality } = readAssetFields({ owner: req.body?.owner, criticality: req.body?.criticality });
  if (owner !== undefined) asset.owner = owner;
  if (criticality !== undefined) asset.criticality = criticality;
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
      severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    });
  }
  for (const f of visibleValues(findings, req)) {
    const dayKey = new Date((f.last_seen || nowEpoch()) * 1000).toISOString().slice(0, 10);
    const b = buckets.find((x) => x.bucket === dayKey);
    if (b) {
      b.observations += 1;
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

app.get('/api/remediation-brief', requireAuth, (req, res) => {
  const brief = buildRemediationBrief(visibleValues(findings, req), {
    workspaceName: workspaceName(req.tenant.tenant_id),
    scope: getTenantScope(req).doc || {},
  });
  if (req.query.format === 'markdown') {
    res.type('text/markdown; charset=utf-8');
    return res.send(renderRemediationBriefMarkdown(brief));
  }
  return res.json(brief);
});

app.get('/api/findings', requireAuth, (req, res) => {
  const severity = String(req.query.severity || '').toLowerCase();
  const status = String(req.query.status || '').toLowerCase();
  const q = String(req.query.q || '').toLowerCase();
  let list = visibleValues(findings, req);
  if (severity && severity !== 'all') list = list.filter((f) => f.severity === severity);
  if (status && status !== 'all') list = list.filter((f) => f.status === status);
  if (q) list = list.filter((f) => `${f.title} ${f.asset} ${f.category || ''}`.toLowerCase().includes(q));
  list.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.last_seen - a.last_seen);
  res.json(paginate(list, req.query.page, req.query.page_size || 100));
});

function setFindingStatus(finding, status) {
  if (status === finding.status) return;
  finding.status = status;
  finding.fix = null;
  if (finding.verification === 'retest_verified_fixed') finding.verification = 'live_scanner';
}

app.post('/api/findings/bulk', requireAuth, async (req, res) => {
  const ids = Array.isArray(req.body?.fingerprints) ? req.body.fingerprints.filter((fp) => typeof fp === 'string') : [];
  if (ids.length > 1000) return res.status(400).json({ detail: 'At most 1000 findings can be changed at once' });
  const status = String(req.body?.status || '').trim();
  if (!VALID_FINDING_STATUSES.has(status)) {
    return res.status(400).json({ detail: `Invalid status '${status}'` });
  }
  const changed = [];
  for (const fp of new Set(ids)) {
    const f = getVisibleRecord(findings, req, fp);
    if (f) {
      setFindingStatus(f, status);
      changed.push([fp, f]);
    }
  }
  findings.setMany(changed);
  const updated = changed.length;
  await appendAudit({ event: 'findings_bulk_updated', target: `${updated}_items`, fingerprints: changed.map(([fp]) => fp), status, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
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
  const { status, owner, due_at: dueAt } = req.body ?? {};
  if (status !== undefined && !VALID_FINDING_STATUSES.has(status)) return res.status(400).json({ detail: `Invalid status '${status}'` });
  if (owner !== undefined && (typeof owner !== 'string' || owner.trim().length > MAX_OWNER_LENGTH)) {
    return res.status(400).json({ detail: `owner must be text of at most ${MAX_OWNER_LENGTH} characters` });
  }
  if (dueAt !== undefined && dueAt !== null && (!Number.isInteger(dueAt) || dueAt < 0 || dueAt > 32503680000)) {
    return res.status(400).json({ detail: 'due_at must be a time in seconds since 1970' });
  }
  if (status !== undefined) setFindingStatus(f, status);
  if (typeof owner === 'string') f.owner = owner.trim();
  if (Number.isInteger(dueAt)) f.due_at = dueAt;
  findings.set(f.fingerprint, f);
  await appendAudit({ event: 'finding_updated', target: f.fingerprint, status: f.status, tenant_id: f.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(f);
});

app.get('/api/policies', requireAuth, (req, res) => {
  const items = visibleValues(policies, req);
  res.json({ count: items.length, items, policies: items });
});

function refuseConfig(body) {
  if (body.config !== undefined) throw httpError(400, 'config is not supported; send include, exclude and allowed_ports as fields of the policy');
}

app.post('/api/policies', requireAuth, requirePermission(PERMISSIONS.POLICY_WRITE), async (req, res) => {
  const body = req.body || {};
  if (body.policy_id !== undefined && String(body.policy_id).trim() !== '') {
    return res.status(400).json({ detail: 'policy_id is generated by the server and cannot be supplied by clients' });
  }
  const tenantId = isAdmin(req) && body.tenant ? String(body.tenant) : req.tenant.tenant_id;
  if (!tenants.has(tenantId)) return res.status(404).json({ detail: `Unknown workspace '${tenantId}'` });
  const id = `pol_${crypto.randomBytes(8).toString('hex')}`;
  if (policies.has(id)) {
    return res.status(409).json({ detail: 'Policy ID collision; please retry' });
  }
  const expiresAt = readExpiry(body.expires_at);
  refuseConfig(body);
  const allowedPorts = readPorts(body.allowed_ports, [80, 443]);
  const policy = {
    policy_id: id,
    tenant_id: tenantId,
    name: String(body.name || body.program || id).trim(),
    program: String(body.program || body.name || id).trim(),
    description: String(body.description || ''),
    authorized_by: String(body.authorized_by || req.tenant.tenant_id),
    authorization_ref: String(body.authorization_ref || `POL-${id.toUpperCase()}`),
    include: readHostPatterns(body.include, 'include'),
    exclude: readHostPatterns(body.exclude, 'exclude'),
    allowed_ports: allowedPorts,
    ...(expiresAt ? { expires_at: expiresAt } : {}),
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
  refuseConfig(b);
  Object.assign(policy, {
    allowed_ports: readPorts(b.allowed_ports, policy.allowed_ports),
    expires_at: b.expires_at === undefined ? policy.expires_at : readExpiry(b.expires_at) ?? undefined,
    include: b.include == null ? policy.include : readHostPatterns(b.include, 'include'),
    exclude: b.exclude == null ? policy.exclude : readHostPatterns(b.exclude, 'exclude'),
  });
  if (typeof b.name === 'string') policy.name = b.name.trim();
  if (typeof b.description === 'string') policy.description = b.description;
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
  }));
  const map = Object.fromEntries(items.map((t) => [t.tenant_id, {
    tier: t.tier, active: t.active, admin: t.admin, scope: t.scope,
  }]));
  res.json({ requesting_tenant: req.tenant.tenant_id, tiers: TIER_ORDER, tenants: map, items });
});

function readMembers(members, tenant) {
  if (!members || typeof members !== 'object' || Array.isArray(members)) throw httpError(400, 'members must be an object of e-mail addresses and roles');
  return Object.fromEntries(Object.entries(members).map(([address, role]) => {
    const email = address.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw httpError(400, `'${address}' is not an e-mail address`);
    if (role === 'admin' || !API_KEY_ROLES.has(role)) throw httpError(400, `The role of ${email} must be viewer, operator, policy_manager or approver`);
    if (ADMIN_FIREBASE_EMAILS.has(email)) throw httpError(400, `${email} administers the platform and sees all workspaces already`);
    const other = workspaceOfMember(email);
    if (other && other !== tenant) throw httpError(409, `${email} belongs to the workspace '${other.tenant_id}' already`);
    return [email, role];
  }));
}

app.patch('/api/tenants/:tenantId', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
  const tenant = tenants.get(req.params.tenantId);
  if (!tenant) return res.status(404).json({ detail: 'Workspace not found' });
  if (tenant.admin) return res.status(400).json({ detail: 'The workspace of the platform administrator cannot be changed.' });
  const { tier = tenant.tier, status = tenant.status } = req.body ?? {};
  if (!TIER_ORDER.includes(tier)) return res.status(400).json({ detail: `tier must be one of: ${TIER_ORDER.join(', ')}` });
  if (!['active', 'suspended'].includes(status)) return res.status(400).json({ detail: 'status must be active or suspended' });
  const { members } = req.body ?? {};
  const people = members === undefined ? {} : { members: readMembers(members, tenant) };
  const removed = people.members ? Object.keys(tenant.members ?? {}).filter((email) => !Object.hasOwn(people.members, email)) : [];
  Object.assign(tenant, { tier, status, active: status === 'active', ...people });
  tenants.set(tenant.tenant_id, tenant);
  if (dbActive && removed.length) trackDbWrite(deleteUsers(removed));
  await appendAudit({ event: 'tenant_updated', target: tenant.tenant_id, tier, status, ...people, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json(tenant);
});

app.delete('/api/tenants/:tenantId', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
  const tenant = tenants.get(req.params.tenantId);
  if (!tenant) return res.status(404).json({ detail: 'Workspace not found' });
  if (tenant.admin) return res.status(400).json({ detail: 'The workspace of the platform administrator cannot be deleted.' });
  if (tenant.active) return res.status(409).json({ detail: 'Suspend the workspace first. Then its people have no access and its scans have stopped.' });
  await appendAudit({ event: 'tenant_deleted', target: tenant.tenant_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  deleteRecords(dbCollections.values(), tenant.tenant_id);
  mfaStates.delete(tenant.tenant_id);
  deletedTenants.set(tenant.tenant_id, { tenant_id: tenant.tenant_id });
  if (dbActive) trackDbWrite(deleteUsers([tenant.owner_email, ...Object.keys(tenant.members ?? {})].filter(Boolean)));
  await commitWorkspaceChanges();
  res.json({ tenant_id: tenant.tenant_id, deleted: true });
});

registerComplianceRoutes(app, {
  appVersion: APP_VERSION,
  requireAuth,
  computeComplianceContext,
  getLastAuditHash: () => lastAuditHash,
  platformSettings,
  signManifest,
  appendAudit,
  commitWorkspaceChanges,
  visibleValues,
  getVisibleRecord,
  jobs,
  getTenantScope,
  evidenceBundles,
  sha256Hex,
});

registerApprovalRoutes(app, {
  requireAuth,
  requirePermission,
  requireMfaIfEnforced,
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
  burstRateLimiter,
  executeAssessmentCore,
  findings,
  jobs,
  ptaasReviews,
  tenants,
  workspaceName,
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

registerTrustNetworkRoutes(app, {
  requireAuth,
  visibleValues,
  getVisibleRecord,
  jobs,
  passports,
  getTenantScope,
  authorizeTarget,
  recordDenial,
  getMfaState,
  platformSettings,
  validResidencyRegions: VALID_RESIDENCY_REGIONS,
  appendAudit,
  commitWorkspaceChanges,
  nowEpoch,
});

if (ENTERPRISE) {
  const { registerEnterpriseRoutes } = await import('./ee/routes.js');
  registerEnterpriseRoutes(app, {
    appVersion: APP_VERSION,
    requireAuth,
    requireAdmin,
    requirePermission,
    requireMfaIfEnforced,
    isAdmin,
    computeComplianceContext,
    verifyAuditChain,
    getVisibleAuditLogs,
    getLastAuditHash: () => lastAuditHash,
    platformSettings,
    validResidencyRegions: VALID_RESIDENCY_REGIONS,
    signManifest,
    appendAudit,
    commitWorkspaceChanges,
    visibleValues,
    getVisibleRecord,
    getTenantScope,
    findings,
    ptaasReviews,
    permits,
    revokedPermits,
    tenants,
    deletedTenants,
    isDbActive: () => dbActive,
    trackDbWrite,
    saveRevokedPermit,
    nowEpoch,
  });
  console.log('[IshAstra] The enterprise features are on. Companies above the limits in ee/LICENSE need a commercial license.');
}

registerRegulatoryRoutes(app, {
  requireAuth,
  workspaceName,
  requirePermission,
  requireMfaIfEnforced,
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

function deleteRecords(collections, tenantId) {
  const own = (record) => (record.tenant_id || DEFAULT_TENANT_ID) === tenantId;
  for (const [id, permit] of permits) {
    if (!own(permit)) continue;
    revokedPermits.add(id);
    if (dbActive) trackDbWrite(saveRevokedPermit(id));
  }
  for (const col of collections) {
    for (const [id, record] of col) if (own(record)) col.delete(id);
  }
}

app.post('/api/workspace/reset', requireAuth, requireAdmin, requireMfaIfEnforced, async (req, res) => {
  const resetCollections = [
    jobs,
    assets,
    findings,
    policies,
    evidenceBundles,
    ptaasReviews,
    passports,
    permits,
    approvals,
    domainVerifications,
    incidents,
  ];
  deleteRecords(resetCollections, req.tenant.tenant_id);
  await appendAudit({ event: 'workspace_reset', target: req.tenant.tenant_id, tenant_id: req.tenant.tenant_id, actor: req.tenant.tenant_id });
  await commitWorkspaceChanges();
  res.json({ reset: true, cleared: true });
});

app.use('/api', (_req, res) => {
  res.status(404).json({ detail: 'API endpoint not found' });
});

app.get('/index.html', (_req, res) => res.redirect(301, '/'));
app.get('/static/index.html', (_req, res) => res.redirect(301, '/'));

app.get('/favicon.ico', (_req, res) => res.sendFile('favicon.ico', { root: PUBLIC_DIR }));

app.use('/static', express.static(PUBLIC_DIR, { index: false }));

app.get('/', (_req, res) => res.set('Cache-Control', 'public, max-age=0').type('html').send(PAGES.index));
app.get('/verify', (_req, res) => res.set('Cache-Control', 'public, max-age=0').type('html').send(PAGES.verify));

app.use((req, res) => {
  if (req.method === 'GET' || req.method === 'HEAD') {
    return res.status(404).type('text/plain').send('Not found');
  }
  return res.status(404).json({ detail: 'Not found' });
});

const BODY_ERRORS = {
  'entity.parse.failed': 'Invalid JSON request body',
  'entity.too.large': 'The request is too large: at most 2 MB for a file, 100 KB for everything else.',
};

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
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
  server = app.listen(PORT, HOST, (err) => {
    if (err) {
      console.error(`[IshAstra] Cannot listen on ${HOST}:${PORT}: ${err.code || err.message}`);
      process.exit(1);
    }
    console.log(`IshAstra v${APP_VERSION} running on http://${HOST}:${server.address()?.port ?? PORT}`);
    resumeDurableJobsOnStartup().catch((err) => {
      console.error('[JobQueue] Startup job recovery error:', err?.message || err);
    });
  });
  // Keep idle connections open longer than the reverse proxy does (Caddy is set to 30 s),
  // so the proxy never reuses a connection that Node has just closed (a 502 for the user).
  server.keepAliveTimeout = envInt('ISHASTRA_KEEPALIVE_TIMEOUT_MS', 65_000, 1_000, 600_000);
  server.headersTimeout = server.keepAliveTimeout + 1_000;
  server.requestTimeout = envInt('ISHASTRA_REQUEST_TIMEOUT_MS', 300_000, 10_000, 3_600_000);
  server.on('error', (err) => {
    console.error(`[IshAstra] Cannot listen on ${HOST}:${PORT}: ${err.code || err.message}`);
    process.exit(1);
  });
}

async function gracefulShutdown(signal) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  console.log(`[IshAstra] ${signal} received; draining connections and flushing persistence...`);
  const exitCode = ['UNCAUGHT_EXCEPTION', 'UNHANDLED_REJECTION'].includes(signal) ? 1 : 0;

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
    gracefulShutdown('UNHANDLED_REJECTION').catch(() => process.exit(1));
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
