#!/usr/bin/env node
// Offline verification for IshAstra evidence bundles and control bundles.
//
//   node scripts/verify-evidence.mjs <bundle.json> [--bundle-token]
//
// Exit codes: 0 valid, 1 invalid, 2 usage error.
//
// The verifier never contacts IshAstra. It needs ISHASTRA_BUNDLE_SECRET (the same
// secret used to sign the bundle) for HMAC control bundles. Evidence bundles that
// only carry member digests and a manifest signature need the same secret for the
// manifest signature; a bundle without a signature is still checked for member
// digests and jurisdiction metadata.

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';

const BUNDLE_FORMAT = 'ISHASTRA-CONTROL-BUNDLE-V2';
const LEGACY_FORMATS = new Set(['ISHASTRA-CONTROL-BUNDLE-V1', BUNDLE_FORMAT]);
const sha256Hex = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function bundleDigest(payload) {
  const { digest, ...withoutDigest } = payload || {};
  return crypto.createHash('sha256').update(canonicalJson(withoutDigest)).digest('hex');
}

function parseArgs(argv) {
  const positional = [];
  let token = null;
  let secret = process.env.ISHASTRA_BUNDLE_SECRET || '';
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--bundle-token') token = argv[++i];
    else if (a === '--secret') secret = argv[++i] || '';
    else if (a === '--help' || a === '-h') return { help: true };
    else positional.push(a);
  }
  if (positional.length > 1) return { error: 'Pass one bundle file (and optionally --bundle-token)' };
  if (!positional[0] && !token) return { error: 'Pass a bundle JSON file, or --bundle-token with the token' };
  return { file: positional[0] || null, token, secret };
}

function checkControlBundle(token, secret) {
  const parts = String(token).split('.');
  if (parts.length !== 3 || !LEGACY_FORMATS.has(parts[0])) {
    return { valid: false, problems: ['Token is not a recognized IshAstra control bundle format'] };
  }
  const [format, encoded, provided] = parts;
  const expected = crypto.createHmac('sha256', secret).update(`${format}.${encoded}`).digest('base64url');
  if (!safeEqual(provided, expected)) return { valid: false, problems: ['HMAC signature mismatch'] };
  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8'));
  } catch {
    return { valid: false, problems: ['Payload is not valid JSON'] };
  }
  const problems = [];
  if (payload.digest !== bundleDigest(payload)) problems.push('Payload digest does not match the signed fields');
  if (payload.compliance_pack_id && !payload.compliance_pack_id.includes('_')) {
    problems.push(`compliance_pack_id "${payload.compliance_pack_id}" does not look like a pack id`);
  }
  return {
    valid: problems.length === 0,
    problems,
    bundle_format: format,
    tenant_id: payload.tenant_id,
    compliance_pack_id: payload.compliance_pack_id || null,
    jurisdiction: payload.jurisdiction || 'Nepal',
    regulator: payload.regulator || 'Nepal Rastra Bank / NTA (as applicable)',
    control_count: payload.control_count,
    attested_count: payload.attested_count,
    digest: payload.digest,
  };
}

function checkEvidenceBundle(bundle, secret) {
  const problems = [];
  if (!bundle || typeof bundle !== 'object') return { valid: false, problems: ['Bundle is not a JSON object'] };

  const manifest = bundle.manifest || null;
  const members = bundle.members || null;
  if (!manifest || !members) {
    return { valid: false, problems: ['Bundle needs both "manifest" and "members"'] };
  }
  if (bundle.signature && secret) {
    const expected = crypto.createHmac('sha256', secret).update(canonicalJson(manifest)).digest('hex');
    if (!safeEqual(bundle.signature, expected)) problems.push('Manifest HMAC signature mismatch');
  } else if (bundle.signature && !secret) {
    problems.push('No ISHASTRA_BUNDLE_SECRET set: manifest signature was not checked');
  }
  if (!manifest.signature && !bundle.signature) problems.push('Bundle has no signature');

  const memberErrors = [];
  for (const [name, expectedHash] of Object.entries(manifest.member_digests || {})) {
    const content = members[name];
    if (typeof content !== 'string') {
      memberErrors.push(`Missing member: ${name}`);
      continue;
    }
    const actual = sha256Hex(content);
    if (!safeEqual(actual, expectedHash)) memberErrors.push(`Digest mismatch for ${name}`);
  }
  if (memberErrors.length) problems.push(...memberErrors);

  const extras = Object.keys(members).filter((k) => !(manifest.member_digests || {})[k]);
  if (extras.length) problems.push(`Members without a manifest digest: ${extras.join(', ')}`);

  if (!manifest.jurisdiction) problems.push('Manifest has no jurisdiction');
  if (!manifest.regulator) problems.push('Manifest has no regulator');
  if (!manifest.compliance_pack_id) problems.push('Manifest has no compliance_pack_id');

  const meta = {
    jurisdiction: manifest.jurisdiction,
    regulator: manifest.regulator,
    compliance_pack_id: manifest.compliance_pack_id || null,
    framework: manifest.framework || null,
    framework_version: manifest.framework_version || null,
    pack_status: manifest.pack_status || null,
    legally_reviewed: manifest.legally_reviewed === true,
  };
  if (manifest.compliance_pack_id && !meta.legally_reviewed) {
    problems.push('compliance_pack_id is not legally reviewed (mapping is draft or needs legal review)');
  }
  return { valid: problems.length === 0, problems, meta, member_count: Object.keys(members).length };
}

const main = async () => {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log([
      'Usage:',
      '  node scripts/verify-evidence.mjs <bundle.json> [--bundle-token <token>] [--secret <secret>]',
      '',
      'Checks an IshAstra evidence bundle (manifest + members + signature) and/or',
      'a signed control bundle token. Set ISHASTRA_BUNDLE_SECRET to the signing key.',
      'Exit 0 = valid, 1 = invalid, 2 = usage error.',
    ].join('\n'));
    return 0;
  }
  if (args.error) {
    console.error(`Error: ${args.error}`);
    return 2;
  }

  const reports = [];
  if (args.token) reports.push(['control bundle', checkControlBundle(args.token, args.secret)]);
  if (args.file) {
    const p = path.resolve(args.file);
    if (!fs.existsSync(p)) {
      console.error(`Error: file not found: ${p}`);
      return 2;
    }
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(p, 'utf-8'));
    } catch (err) {
      console.error(`Error: invalid JSON in ${p}: ${err.message}`);
      return 2;
    }
    if (parsed.manifest || parsed.members || parsed.signature) {
      reports.push(['evidence bundle', checkEvidenceBundle(parsed, args.secret)]);
    } else if (typeof parsed === 'string') {
      reports.push(['control bundle', checkControlBundle(parsed, args.secret)]);
    } else if (parsed.token) {
      reports.push(['control bundle', checkControlBundle(parsed.token, args.secret)]);
    } else {
      console.error(`Error: ${p} is neither an evidence bundle nor a control bundle token`);
      return 2;
    }
  }

  let ok = true;
  for (const [kind, result] of reports) {
    console.log(`\n${kind}: ${result.valid ? 'VALID' : 'INVALID'}`);
    if (result.bundle_format) console.log(`  bundle_format: ${result.bundle_format}`);
    if (result.tenant_id) console.log(`  tenant_id: ${result.tenant_id}`);
    if (result.compliance_pack_id) console.log(`  compliance_pack_id: ${result.compliance_pack_id}`);
    if (result.jurisdiction) console.log(`  jurisdiction: ${result.jurisdiction}`);
    if (result.regulator) console.log(`  regulator: ${result.regulator}`);
    if (result.meta) {
      console.log(`  framework: ${result.meta.framework || '-'}`);
      console.log(`  pack_status: ${result.meta.pack_status || '-'}`);
      console.log(`  legally_reviewed: ${result.meta.legally_reviewed}`);
    }
    if (result.control_count !== undefined) console.log(`  controls: ${result.attested_count ?? '?'}/${result.control_count} attested`);
    if (result.member_count !== undefined) console.log(`  members: ${result.member_count}`);
    if (result.digest) console.log(`  digest: ${result.digest}`);
    for (const problem of result.problems || []) console.log(`  ! ${problem}`);
    if (!result.valid) ok = false;
  }

  if (reports.length === 0) {
    console.error('Error: nothing to verify');
    return 2;
  }
  console.log(`\nResult: ${ok ? 'PASS' : 'FAIL'}`);
  return ok ? 0 : 1;
};

main().then((code) => process.exit(code)).catch((err) => {
  console.error(`Unexpected error: ${err.message}`);
  process.exit(1);
});
