// Load and validate IshAstra compliance packs from compliance_packs/.
//
// A pack is a JSON document with an id, jurisdiction, regulator, framework name,
// review status, a clause-to-control mapping, the evidence artifacts it needs, the
// verification format, and source references.
//
// Loader rules:
// - Pack ids are derived from the folder name, so a folder and pack.json disagree
//   is an error.
// - Any mapping row that is not legally reviewed keeps its own review_status.
//   The loader never upgrades a row to "verified".
// - Template packs are reported separately and are not counted as implemented packs.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PACKS_DIR = path.join(ROOT_DIR, 'compliance_packs');
const REQUIRED_TOP_LEVEL = [
  'pack_id',
  'name',
  'jurisdiction',
  'regulator',
  'framework',
  'status',
  'evidence_format',
  'verification',
  'required_evidence_artifacts',
  'source_references',
];
const VALID_STATUSES = new Set(['draft', 'verified', 'needs legal review']);
const COMPLIANCE_PACK_ID_PATTERN = /^(np|asia)_[a-z0-9]+(_[a-z0-9]+)*$/;

export function isValidPackStatus(status) {
  return VALID_STATUSES.has(String(status || ''));
}

export function isLegallyReviewed(pack) {
  return pack?.legal_review?.status === 'reviewed' && pack?.legal_review?.reviewer;
}

export function loadPackFromDirectory(dirPath) {
  const packPath = path.join(dirPath, 'pack.json');
  if (!fs.existsSync(packPath)) {
    return { ok: false, error: `Missing pack.json in ${dirPath}` };
  }
  let pack;
  try {
    pack = JSON.parse(fs.readFileSync(packPath, 'utf-8'));
  } catch (err) {
    return { ok: false, error: `Invalid JSON in ${packPath}: ${err.message}` };
  }

  const errors = [];
  const dirName = path.basename(path.normalize(dirPath));
  if (pack.pack_id !== dirName) {
    errors.push(`pack_id "${pack.pack_id}" does not match folder "${dirName}"`);
  }
  if (pack.pack_id && !COMPLIANCE_PACK_ID_PATTERN.test(pack.pack_id)) {
    errors.push(`pack_id "${pack.pack_id}" is not in a stable np_/asia_ id form`);
  }
  if (!isValidPackStatus(pack.status)) {
    errors.push(`status "${pack.status}" must be one of: ${[...VALID_STATUSES].join(', ')}`);
  }
  for (const field of REQUIRED_TOP_LEVEL) {
    if (pack[field] === undefined || pack[field] === null || pack[field] === '') {
      errors.push(`missing required field "${field}"`);
    }
  }

  const mapping = Array.isArray(pack.clause_mapping) ? pack.clause_mapping
    : Array.isArray(pack.obligation_crosswalk) ? pack.obligation_crosswalk
      : [];
  if (mapping.length === 0) {
    errors.push('mapping is empty (expected clause_mapping or obligation_crosswalk rows)');
  }
  for (const row of mapping) {
    for (const field of ['id', 'review_status']) {
      if (!row[field]) errors.push(`mapping row ${row.id || '(no id)'} is missing "${field}"`);
    }
    if (!isValidPackStatus(row.review_status)) {
      errors.push(`mapping row ${row.id} has invalid review_status "${row.review_status}"`);
    }
    if (row.is_legal_reviewed === true && row.review_status !== 'verified') {
      errors.push(`mapping row ${row.id} claims is_legal_reviewed but is not "verified"`);
    }
    if (row.is_legal_reviewed === false && row.review_status === 'verified') {
      errors.push(`mapping row ${row.id} is marked verified without a legal review record`);
    }
  }

  const required = Array.isArray(pack.required_evidence_artifacts)
    ? pack.required_evidence_artifacts
    : (pack.obligation_crosswalk || []).flatMap((row) => row.required_artifacts || []);
  if (required.length === 0) {
    errors.push('no required evidence artifacts listed');
  }
  if (pack.source_references && pack.source_references.length === 0) {
    errors.push('source_references must list at least one reference');
  }
  if (!Array.isArray(pack.source_references) && pack.source_references !== undefined) {
    errors.push('source_references must be an array');
  }

  if (pack.is_template) {
    if (!/template/i.test(`${pack.name} ${pack.implement_state || ''}`)) {
      errors.push('template pack must name itself as a template and be marked as not implemented');
    }
    if (pack.implement_state !== 'placeholder') {
      errors.push('template pack implement_state must be "placeholder"');
    }
    if (pack.not_implemented_in_this_release && pack.not_implemented_in_this_release.length === 0) {
      errors.push('template pack must state what is not implemented');
    }
  }

  const legalReview = pack.legal_review || {};
  if (legalReview.required === true && legalReview.status !== 'not reviewed') {
    // Allowed only when a reviewer is recorded.
    if (!legalReview.reviewer) {
      errors.push('legal_review.required is true but no reviewer is recorded');
    }
  }

  return {
    ok: errors.length === 0,
    pack,
    path: packPath,
    errors,
    mapping_rows: mapping.length,
  };
}

export function listPackDirectories({ packsDir = PACKS_DIR } = {}) {
  if (!fs.existsSync(packsDir)) return [];
  return fs.readdirSync(packsDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
}

/**
 * Load every pack. Never throws on a bad pack; returns per-pack errors so a
 * broken file cannot take the API down.
 */
export function loadAllPacks({ packsDir = PACKS_DIR } = {}) {
  return listPackDirectories({ packsDir }).map((dirName) => {
    const loaded = loadPackFromDirectory(path.join(packsDir, dirName));
    return { dir: dirName, ...loaded };
  });
}

export function loadCompliancePack(packId, { packsDir = PACKS_DIR } = {}) {
  const found = loadAllPacks({ packsDir }).find((p) => p.ok && p.pack.pack_id === packId);
  if (!found) {
    return { ok: false, error: `Compliance pack "${packId}" not found` };
  }
  return { ok: true, pack: found.pack, path: found.path };
}

export function compliancePackCatalogue({ packsDir = PACKS_DIR } = {}) {
  const packs = loadAllPacks({ packsDir });
  const errors = packs.filter((p) => !p.ok).map((p) => ({ pack: p.dir, errors: p.errors }));
  const valid = packs.filter((p) => p.ok);
  return {
    pack_count: valid.length,
    packs: valid.map((p) => {
      const pack = p.pack;
      return {
        pack_id: pack.pack_id,
        jurisdiction: pack.jurisdiction,
        regulator: pack.regulator,
        framework: pack.framework,
        status: pack.status,
        is_template: Boolean(pack.is_template),
        mapping_rows: p.mapping_rows,
        legally_reviewed: isLegallyReviewed(pack),
        path: p.path,
      };
    }),
    errors,
  };
}

export function packsForJurisdiction(jurisdiction, { packsDir = PACKS_DIR } = {}) {
  const want = String(jurisdiction || '').toLowerCase();
  return compliancePackCatalogue({ packsDir }).packs.filter((p) => p.jurisdiction?.toLowerCase() === want);
}

export function evidenceMetadataForPack(pack) {
  if (!pack) return null;
  return {
    compliance_pack_id: pack.pack_id,
    jurisdiction: pack.jurisdiction,
    regulator: pack.regulator,
    framework: pack.framework,
    framework_version: pack.framework_version || null,
    pack_status: pack.status,
    legally_reviewed: isLegallyReviewed(pack),
  };
}
