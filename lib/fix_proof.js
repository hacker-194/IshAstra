// Proof that a finding was fixed. Unlike the other signed records, anyone can check it with the public key.
import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';

export const PROOF_TYPE = 'ishastra-fix-proof-v1';

const seed = crypto.hkdfSync('sha256', (process.env.ISHASTRA_BUNDLE_SECRET || '').trim() || crypto.randomBytes(32), '', PROOF_TYPE, 32);
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex'); // the fixed header of an Ed25519 private key (RFC 8410)
const privateKey = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(seed)]), format: 'der', type: 'pkcs8' });

export const PUBLIC_KEY = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('base64');

export function signProof(facts) {
  const proof = { type: PROOF_TYPE, ...facts, public_key: PUBLIC_KEY };
  return { ...proof, signature: crypto.sign(null, Buffer.from(canonicalJson(proof)), privateKey).toString('base64') };
}

/** Checks a proof with a key that the caller trusts, never with the key that the proof itself names. */
export function isGenuineProof(proof, publicKey = PUBLIC_KEY) {
  if (proof?.type !== PROOF_TYPE || typeof proof.signature !== 'string') return false;
  const { signature, ...facts } = proof;
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' });
    return key.asymmetricKeyType === 'ed25519' && crypto.verify(null, Buffer.from(canonicalJson(facts)), key, Buffer.from(signature, 'base64'));
  } catch {
    return false; // not a key
  }
}
