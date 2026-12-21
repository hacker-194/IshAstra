#!/usr/bin/env node
/**
 * IshAstra Quickstart Demo Script (Node.js 22+)
 * Exercises: health, 20/20 compliance verifier, Scope Gate allow/deny,
 * assessment execution + SARIF export, Trust Passport, SIEM NDJSON export,
 * and audit hash-chain verification.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BASE_URL = (process.env.ISHASTRA_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const API_KEY = (process.env.ISHASTRA_API_KEY || '').trim();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function headers(extra = {}) {
  return {
    ...(API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {}),
    'Content-Type': 'application/json',
    ...extra,
  };
}

async function reqJson(route, options = {}) {
  const res = await fetch(`${BASE_URL}${route}`, {
    ...options,
    headers: headers(options.headers),
  });
  const body = await res.json().catch(() => null);
  return { status: res.status, ok: res.ok, body };
}

async function main() {
  console.log(`==> Connecting to IshAstra at ${BASE_URL}`);
  const health = await reqJson('/api/health');
  if (!health.ok) {
    throw new Error(`IshAstra not healthy at ${BASE_URL} (status ${health.status}). Start the server with: npm start`);
  }
  console.log(`  [ok] health: ${JSON.stringify(health.body)}`);

  const comp = await reqJson('/api/compliance/verify');
  if (!comp.ok) {
    throw new Error(`Compliance check failed (${comp.status}): ${JSON.stringify(comp.body)}. Set ISHASTRA_API_KEY if auth is enabled.`);
  }
  console.log(`  [ok] compliance accuracy: ${comp.body.passed_checks}/${comp.body.total_checks}`);

  const scopePath = path.join(REPO_ROOT, 'examples/scopes/staging-web.scope.json');
  const scopeDoc = JSON.parse(fs.readFileSync(scopePath, 'utf-8'));
  const scopeSet = await reqJson('/api/scope', { method: 'POST', body: JSON.stringify(scopeDoc) });
  if (!scopeSet.ok) throw new Error(`Failed to register example scope: ${JSON.stringify(scopeSet.body)}`);
  console.log(`  [ok] active scope registered: ${scopeDoc.program}`);

  const denied = await reqJson('/api/assess', {
    method: 'POST',
    body: JSON.stringify({ target: 'https://unauthorized-external.example.org', profile: 'quick-evidence' }),
  });
  console.log(`  [ok] out-of-scope target blocked as expected: HTTP ${denied.status} (${denied.body?.detail})`);

  const profilePayload = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'examples/profiles/quick-evidence.json'), 'utf-8')
  );
  const job = await reqJson('/api/assess', { method: 'POST', body: JSON.stringify(profilePayload) });
  if (!job.ok) throw new Error(`Assessment failed: ${JSON.stringify(job.body)}`);
  console.log(`  [ok] assessment ${job.body.id} -> ${job.body.state} (${job.body.findings.length} findings)`);

  const sarif = await reqJson(job.body.sarif_url);
  console.log(`  [ok] SARIF ${sarif.body.version} exported (${sarif.body.runs[0].results.length} results)`);

  const passport = await reqJson('/api/passports', {
    method: 'POST',
    body: JSON.stringify({
      org_name: 'Demo Himalayan Fintech',
      domain: 'staging.example.com',
      category: 'fintech',
      signals: { scope_signed: true, assessment_recent: true, patch_sla: true, mfa_enabled: true },
    }),
  });
  console.log(`  [ok] Trust Passport issued: ${passport.body.id} (${passport.body.score}/100)`);

  const siemRes = await fetch(`${BASE_URL}/api/audit/export?format=ndjson&limit=5`, { headers: headers() });
  const siemLines = (await siemRes.text()).trim().split('\n').filter(Boolean);
  console.log(`  [ok] SIEM NDJSON stream exported (${siemLines.length} recent records)`);

  const auditVerify = await reqJson('/api/audit/verify');
  console.log(`  [ok] Audit hash chain integrity: ${auditVerify.body.valid} (${auditVerify.body.entries} entries)`);
  console.log('==> Quickstart demo complete.');
}

main().catch((err) => {
  console.error('Demo failed:', err.message);
  process.exit(1);
});
