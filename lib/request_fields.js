import { isDeepStrictEqual } from 'node:util';
import { readAuthHeaders } from './ssrf_guard.js';
import { httpError } from './http_error.js';

export function readPorts(raw, fallback) {
  const ports = [raw ?? []].flat().map(Number);
  if (ports.some((n) => !Number.isInteger(n) || n < 1 || n > 65535)) {
    throw httpError(400, 'allowed_ports must be whole numbers from 1 to 65535');
  }
  return ports.length ? ports : fallback;
}

export function readExpiry(raw) {
  if (!raw) return null;
  const time = Date.parse(String(raw));
  if (!Number.isFinite(time)) throw httpError(400, 'Invalid expires_at timestamp');
  return new Date(time).toISOString();
}

const ASSET_TYPES = new Set(['web', 'api', 'mobile', 'cloud', 'network']);
const ASSET_CRITICALITIES = new Set(['critical', 'high', 'medium', 'low']);
export const MAX_OWNER_LENGTH = 120;
const MAX_TAGS = 20;
const MAX_TAG_LENGTH = 64;
export function readAssetFields(body) {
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

export function readSignIns(first, second) {
  const [authHeaders, secondHeaders] = [[first, 'auth_headers'], [second, 'second_auth_headers']].map(([raw, field]) => {
    const parsed = readAuthHeaders(raw, field);
    if (parsed?.error) throw httpError(400, parsed.error);
    return parsed?.headers ?? null;
  });
  if (secondHeaders && !authHeaders) throw httpError(400, 'second_auth_headers needs auth_headers of a first account to compare with');
  if (secondHeaders && isDeepStrictEqual(authHeaders, secondHeaders)) throw httpError(400, 'second_auth_headers must belong to another account than auth_headers');
  return { authHeaders, secondHeaders };
}
