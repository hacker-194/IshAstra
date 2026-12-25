#!/usr/bin/env node
// Checks evidence bundles and control bundles without contacting the server.
import fs from 'node:fs';
import crypto from 'node:crypto';
import { inspect, parseArgs } from 'node:util';
import '../lib/env.js';
import { canonicalJson } from '../lib/audit_chain.js';
import { isGenuineProof, PROOF_TYPE } from '../lib/fix_proof.js';

const USAGE = `Usage:
  ishastra verify-bundle <bundle.json|token> [--bundle-token <token>] [--secret=<key>]
  ishastra verify-bundle <proof.json> --public-key=<key>
  node scripts/verify-evidence.mjs takes the same arguments

Checks the signature and the digests of an evidence bundle or a control bundle.
The signing key is taken from ISHASTRA_BUNDLE_SECRET (environment or .env).
A proof of fix needs no secret, only the public key of the installation that issued it:
take it from https://<that installation>/api/public/signing-key, not from the proof.
With --secret=<key>, other users of this computer can see the key while the check runs.
Exit 0 = valid, 1 = invalid, 2 = usage error.`;

function usageError(message) {
  console.error(`Error: ${message}\n\n${USAGE}`);
  process.exit(2);
}

function readArgs() {
  try {
    return parseArgs({
      allowPositionals: true,
      options: { 'bundle-token': { type: 'string' }, secret: { type: 'string' }, 'public-key': { type: 'string' }, help: { type: 'boolean', short: 'h' } },
    });
  } catch (err) {
    return usageError(err.message);
  }
}

// Returns the parsed JSON of a file, or the token itself.
function readBundle(input) {
  if (input.startsWith('ISHASTRA-') && !fs.existsSync(input)) return input;
  try {
    const text = fs.readFileSync(input, 'utf-8').trim();
    return text.startsWith('ISHASTRA-') ? text : JSON.parse(text);
  } catch (err) {
    return usageError(`cannot read ${inspect(input)}: ${err instanceof SyntaxError ? 'not a JSON file' : err.message}`);
  }
}

function describeProof(proof, publicKey) {
  const problem = publicKey ? 'The public key did not sign this proof' : 'Pass --public-key=<key> of the installation that issued the proof';
  return { problems: publicKey && isGenuineProof(proof, publicKey) ? [] : [problem], notes: [], signed: proof };
}

function describeEvidenceBundle(bundle, secret) {
  const { manifest, members, signature } = bundle;
  if (!manifest || !members) return { problems: ['The bundle needs both "manifest" and "members"'] };
  const { signatureValid, problems } = checkEvidenceBundle(bundle, (record) => crypto.createHmac('sha256', secret).update(canonicalJson(record)).digest('hex'));
  if (!signature) problems.unshift('The bundle has no signature');
  else if (!signatureValid) problems.unshift('The signature does not match the manifest');

  const notes = [];
  if (!manifest.compliance_pack_id) notes.push('no compliance pack was chosen for this bundle');
  else if (manifest.legally_reviewed !== true) notes.push('the compliance pack is not legally reviewed');
  const unsigned = Object.keys(bundle).filter((key) => !['manifest', 'members', 'signature', ...('tenant_id' in manifest ? ['tenant_id'] : [])].includes(key));
  if (unsigned.length) notes.push(`not covered by the signature: ${unsigned.map((key) => inspect(key)).join(', ')}`);
  return { problems: problems.map((p) => p.replace(/[^\x20-\x7e]/g, '?')), notes, signed: manifest };
}

const { values, positionals } = readArgs();
if (values.help) {
  console.log(USAGE);
  process.exit(0);
}
const inputs = [...positionals, values['bundle-token']].filter(Boolean);
if (!inputs.length) usageError('pass a bundle file or a control bundle token');
// An Ed25519 key in base64. Anything else says nothing about the proof.
if (values['public-key'] && !/^MCowBQYDK2VwAyEA[\w+/]{43}=$/.test(values['public-key'])) usageError('--public-key is not a public key: copy "public_key" from https://<that installation>/api/public/signing-key');
const bundles = inputs.map(readBundle);

if (values.secret) process.env.ISHASTRA_BUNDLE_SECRET = values.secret;
const secret = (process.env.ISHASTRA_BUNDLE_SECRET || '').trim();
if (!secret && !bundles.every((bundle) => bundle?.type === PROOF_TYPE)) {
  console.log('INVALID: ISHASTRA_BUNDLE_SECRET is not set, so no signature can be checked');
  process.exit(1);
}
const { checkEvidenceBundle, verifyBundle } = await import('../lib/control_bundle.js'); // reads the secret when it loads

let ok = true;
for (const [i, bundle] of bundles.entries()) {
  const token = typeof bundle === 'string' ? bundle : bundle?.token || bundle?.bundle?.token;
  let kind = 'evidence bundle';
  let result;
  if (bundle?.type === PROOF_TYPE) {
    kind = 'proof of fix';
    result = describeProof(bundle, values['public-key']);
  } else if (bundle?.manifest || bundle?.members || bundle?.signature) {
    result = describeEvidenceBundle(bundle, secret);
  } else if (token) {
    kind = 'control bundle';
    const { valid, reason, payload } = verifyBundle(token);
    result = {
      problems: valid ? [] : [reason],
      notes: bundle === token ? [] : ['only the token is signed, not the other fields of this file'],
      signed: payload,
    };
  } else {
    usageError(`${inspect(inputs[i])} is neither a proof, an evidence bundle nor a control bundle`);
  }

  const valid = result.problems.length === 0;
  ok &&= valid;
  console.log(`\n${kind}: ${valid ? 'VALID' : 'INVALID'}`);
  if (valid) {
    for (const [key, value] of Object.entries(result.signed)) {
      if (value !== null && typeof value !== 'object') console.log(`  ${key}: ${inspect(value)}`);
    }
    for (const note of result.notes) console.log(`  note: ${note}`);
  }
  for (const problem of result.problems) console.log(`  ! ${problem}`);
}
console.log(`\nResult: ${ok ? 'PASS' : 'FAIL'}`);
process.exitCode = ok ? 0 : 1;
