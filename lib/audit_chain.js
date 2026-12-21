import crypto from 'node:crypto';

export function safeEqualHex(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeChainHash(prevHash, entry, hmacKey = '') {
  const payload = `${prevHash}:${canonicalJson(entry)}`;
  if (hmacKey) {
    return crypto.createHmac('sha256', hmacKey).update(payload).digest('hex');
  }
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export function verifyAuditChainEntries(entries, hmacKey = '') {
  let prev = '0'.repeat(64);
  for (const item of entries) {
    const { chain_hash, prev_hash: declaredPrev, ...raw } = item;
    if (declaredPrev && !safeEqualHex(declaredPrev, prev)) {
      return {
        valid: false,
        detail: `Previous hash link broken at timestamp ${item.timestamp}`,
      };
    }
    const expected = computeChainHash(prev, raw, hmacKey);
    if (!safeEqualHex(expected, chain_hash)) {
      return {
        valid: false,
        detail: `Hash mismatch at timestamp ${item.timestamp}`,
      };
    }
    prev = chain_hash;
  }
  return {
    valid: true,
    detail: `Verified ${entries.length} audit entries`,
  };
}
