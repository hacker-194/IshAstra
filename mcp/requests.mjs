import process from 'node:process';
import { URLSearchParams } from 'node:url';

function required(value, name) {
  if (value == null || value === '') throw new Error(`${name} is required`);
  return value;
}

function queryString(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value != null && value !== '') search.set(key, String(value));
  }
  const s = search.toString();
  return s ? `?${s}` : '';
}

export const TOOL_REQUESTS = {
  list_assessments: (args = {}) => ({
    method: 'GET',
    path: `/api/assess${queryString({ state: args.state, q: args.q })}`,
  }),
  get_assessment: (args = {}) => ({
    method: 'GET',
    path: `/api/assess/${encodeURIComponent(required(args.job_id, 'job_id'))}`,
  }),
  get_assessment_sarif: (args = {}) => ({
    method: 'GET',
    path: `/api/assess/${encodeURIComponent(required(args.job_id, 'job_id'))}/sarif`,
  }),
  get_assessment_report: (args = {}) => ({
    method: 'GET',
    path: `/api/assess/${encodeURIComponent(required(args.job_id, 'job_id'))}/report`,
  }),
  run_assessment: (args = {}) => ({
    method: 'POST',
    path: '/api/assess',
    body: {
      target: required(args.target, 'target'),
      ...(args.profile ? { profile: args.profile } : {}),
      ...(args.policy_id ? { policy_id: args.policy_id } : {}),
      async: args.async === true,
    },
  }),
  get_scope: () => ({ method: 'GET', path: '/api/scope' }),
  check_scope: (args = {}) => ({
    method: 'POST',
    path: '/api/scope/check',
    body: { target: required(args.target, 'target') },
  }),
  list_policies: () => ({ method: 'GET', path: '/api/policies' }),
  get_policy: (args = {}) => ({
    method: 'GET',
    path: `/api/policies/${encodeURIComponent(required(args.policy_id, 'policy_id'))}`,
  }),
};

const toInt = (v, def, min, max) => {
  const n = Number.parseInt(String(v ?? '').trim(), 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
};

export function createCallGuard(env = process.env) {
  const maxCalls = toInt(env.ISHASTRA_MCP_MAX_CALLS, 100, 1, 1000000);
  const maxRepeat = toInt(env.ISHASTRA_MCP_MAX_REPEAT, 20, 1, 1000000);
  let calls = 0;
  let lastSig = null;
  let repeat = 0;
  return function guard(tool, args) {
    if (++calls > maxCalls) {
      throw new Error(`MCP session call limit reached (${maxCalls}). Stop and report to the operator; raise ISHASTRA_MCP_MAX_CALLS to allow more.`);
    }
    const sig = `${tool}:${JSON.stringify(args ?? {})}`;
    repeat = sig === lastSig ? repeat + 1 : 1;
    lastSig = sig;
    if (repeat > maxRepeat) {
      throw new Error(`Same MCP call repeated ${repeat} times (limit ${maxRepeat}) — likely a loop. Change the request or stop; raise ISHASTRA_MCP_MAX_REPEAT to allow more.`);
    }
  };
}

export function resolveConfig(env = process.env) {
  const baseUrl = (env.ISHASTRA_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
  const apiKey = env.ISHASTRA_API_KEY || '';
  if (!apiKey) {
    throw new Error(
      'ISHASTRA_API_KEY is required. Create a least-privilege API key in IshAstra and set it in the MCP client env; the MCP server never runs unauthenticated.',
    );
  }
  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new Error(`ISHASTRA_URL is not a valid address: ${baseUrl}`);
  }
  const loopback = /^(localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i.test(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error(
      'ISHASTRA_URL must use https:// unless it points to this computer (localhost); otherwise the API key would travel unencrypted.',
    );
  }
  return { baseUrl, apiKey };
}

export async function callIshastra(config, tool, args, fetchImpl = globalThis.fetch) {
  const build = TOOL_REQUESTS[tool];
  if (!build) throw new Error(`unknown tool: ${tool}`);
  const { method, path, body } = build(args || {});
  let res;
  let text;
  try {
    res = await fetchImpl(config.baseUrl + path, {
      method,
      headers: {
        authorization: `Bearer ${config.apiKey}`,
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    text = await res.text();
  } catch (err) {
    throw new Error(`No answer from ${config.baseUrl} (${err.cause?.code || err.message}). An assessment that was started goes on; list_assessments shows it.`, { cause: err });
  }
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  return { ok: res.ok, status: res.status, data };
}
