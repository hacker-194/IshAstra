import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isUsableAssessment } from './compliance.js';

export function resolveQueueFilePath({ env = process.env, cwd = process.cwd() } = {}) {
  const configured = String(env.ISHASTRA_JOB_QUEUE_FILE || '').trim();
  if (['off', 'none', 'false', '0', 'memory'].includes(configured.toLowerCase())) {
    return null;
  }
  if (configured) {
    return path.isAbsolute(configured) ? configured : path.resolve(cwd, configured);
  }
  return null;
}

function isOwnFile(file) {
  const { uid, mode } = fs.lstatSync(file);
  return uid === process.getuid?.() && (mode & 0o022) === 0;
}

export function loadLocalQueueSnapshot(filePath) {
  if (!filePath) return { jobs: [], scopes: {}, audit: null };
  const candidates = [filePath];
  const tmpFallback = path.join(os.tmpdir(), path.basename(filePath));
  if (tmpFallback !== filePath) candidates.push(tmpFallback);

  for (const candidate of candidates) {
    try {
      if (!fs.existsSync(candidate) || (candidate !== filePath && !isOwnFile(candidate))) continue;
      const raw = fs.readFileSync(candidate, 'utf8');
      if (!raw.trim()) continue;
      const parsed = JSON.parse(raw);
      return {
        jobs: Array.isArray(parsed.jobs) ? parsed.jobs : [],
        scopes: parsed.scopes && typeof parsed.scopes === 'object' ? parsed.scopes : {},
        audit: parsed.audit && typeof parsed.audit === 'object' ? parsed.audit : null,
      };
    } catch (err) {
      console.warn(`[JobQueue] Failed to read queue snapshot from ${candidate}:`, err?.message || err);
    }
  }
  return { jobs: [], scopes: {}, audit: null };
}

function atomicWriteJson(targetPath, dataObj) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(dataObj), { mode: 0o600, flag: 'wx' });
  fs.renameSync(tmpPath, targetPath);
}

export function saveLocalQueueSnapshot(filePath, { jobsMap, tenantScopesMap, activeScope, auditSnapshot } = {}) {
  if (!filePath) return null;
  const scopes = {};
  if (activeScope?.doc) {
    scopes.admin = activeScope;
  }
  if (tenantScopesMap instanceof Map) {
    for (const [k, v] of tenantScopesMap.entries()) {
      scopes[k] = v;
    }
  }
  const payload = {
    version: 2,
    updated_at: new Date().toISOString(),
    jobs: jobsMap instanceof Map ? Array.from(jobsMap.values()) : [],
    scopes,
    ...(auditSnapshot ? { audit: auditSnapshot } : {}),
  };

  try {
    atomicWriteJson(filePath, payload);
    return filePath;
  } catch (err) {
    if (err?.code === 'EROFS' || err?.code === 'EACCES' || err?.code === 'EPERM') {
      const fallbackPath = path.join(os.tmpdir(), path.basename(filePath));
      try {
        atomicWriteJson(fallbackPath, payload);
        return fallbackPath;
      } catch (fallbackErr) {
        console.warn('[JobQueue] Fallback queue persistence failed:', fallbackErr?.message || fallbackErr);
      }
    } else {
      console.warn('[JobQueue] Queue persistence failed:', err?.message || err);
    }
    return null;
  }
}

export function findRecoverableJobs(jobsMap) {
  if (!(jobsMap instanceof Map)) return [];
  return Array.from(jobsMap.values())
    .filter((job) => job && (job.state === 'queued' || job.state === 'running'))
    .sort((a, b) => Number(a.created_at || 0) - Number(b.created_at || 0));
}

// Findings, proofs of a fix and evidence bundles look up their assessment. Reports and plan limits need the newest one of each target.
export function findOldAssessments({ jobs, findings, evidenceBundles, before }) {
  const finishedAt = (job) => job.finished_at ?? job.created_at;
  const finished = [...jobs.values()].filter((job) => !['queued', 'running'].includes(job.state)).sort((a, b) => finishedAt(a) - finishedAt(b));
  const newest = new Map(finished.filter(isUsableAssessment).map((job) => [JSON.stringify([job.tenant_id, job.target, job.profile]), job.id]));
  const needed = new Set([
    ...newest.values(),
    ...[...findings.values()].flatMap((f) => [f.job_id, f.fix?.job_id]),
    ...[...evidenceBundles.values()].map((bundle) => bundle.manifest?.job_id),
  ]);
  return finished.filter((job) => finishedAt(job) < before && !needed.has(job.id));
}
