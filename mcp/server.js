// IshAstra MCP server: an AI-facing door to IshAstra's own authenticated HTTP API.
// Non-destructive, read-mostly: it lists capabilities and scope, checks a target
// against scope, and starts/reads scope-gated assessments. It adds no new capability
// and sends all target egress through IshAstra's existing scope proxy and audit log.
//
// Config (env): ISHASTRA_URL (default http://localhost:3000), ISHASTRA_TOKEN (an API
// key, sent as `Authorization: Bearer <token>`). Run with: node mcp/server.js
/* global process, fetch */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { pathToFileURL } from 'node:url';
import { ADAPTER_LIST, PROFILES, PROFILE_TIME_BUDGETS } from '../lib/adapters.js';

const NOTE = 'IshAstra runs only non-destructive, scope-gated checks on authorized targets; all target egress goes through its scope proxy and is audit-logged.';

/** One read-mostly call to IshAstra's own API, carrying the configured API key. */
export async function callApi(path, { method = 'GET', body } = {}) {
  const base = (process.env.ISHASTRA_URL || 'http://localhost:3000').replace(/\/+$/, '');
  const token = process.env.ISHASTRA_TOKEN || '';
  const res = await fetch(`${base}${path}`, {
    method,
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json };
}

function capabilities() {
  return {
    adapters: ADAPTER_LIST.map((a) => ({
      id: a.id, name: a.name, enforcement: a.enforcement, available: a.available,
      time_budget_s: a.time_budget_s, detail: a.detail,
    })),
    profiles: Object.fromEntries(Object.entries(PROFILES).map(
      ([profile, ids]) => [profile, { adapters: ids, time_budget_s: PROFILE_TIME_BUDGETS[profile] }],
    )),
    note: NOTE,
  };
}

export const TOOLS = [
  {
    name: 'ishastra_capabilities',
    description: 'List IshAstra assessment adapters and scan profiles (with per-profile time budgets). No arguments; answered locally, no scan is run.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'ishastra_get_scope',
    description: 'Return the current authorized scope (include/exclude host patterns). IshAstra only assesses what is in scope.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'ishastra_check_target',
    description: 'Check whether a target URL or host is in the authorized scope, without running any scan.',
    inputSchema: {
      type: 'object',
      properties: { target: { type: 'string', description: 'A URL or host, e.g. https://app.example.com' } },
      required: ['target'], additionalProperties: false,
    },
  },
  {
    name: 'ishastra_assess',
    description: 'Start a non-destructive, scope-gated assessment of an authorized target and return its job id. Rejected server-side if the target is out of scope. Poll ishastra_assess_status for results.',
    inputSchema: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'The in-scope URL or host to assess' },
        profile: { type: 'string', description: `A scan profile (default quick-evidence). One of: ${Object.keys(PROFILES).join(', ')}` },
      },
      required: ['target'], additionalProperties: false,
    },
  },
  {
    name: 'ishastra_assess_status',
    description: 'Get the status and findings of an assessment job started with ishastra_assess.',
    inputSchema: {
      type: 'object',
      properties: { job_id: { type: 'string' } },
      required: ['job_id'], additionalProperties: false,
    },
  },
  {
    name: 'ishastra_executive_report',
    description: 'Return the current workspace executive report (posture summary, findings by severity, compliance coverage).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
];

export const HANDLERS = {
  ishastra_capabilities: async () => ({ status: 200, json: capabilities() }),
  ishastra_get_scope: async () => callApi('/api/scope'),
  ishastra_check_target: async (args) => callApi('/api/scope/check', { method: 'POST', body: { target: String(args?.target ?? '') } }),
  ishastra_assess: async (args) => callApi('/api/assess', {
    method: 'POST',
    body: { target: String(args?.target ?? ''), profile: String(args?.profile || 'quick-evidence'), async: true },
  }),
  ishastra_assess_status: async (args) => callApi(`/api/assess/${encodeURIComponent(String(args?.job_id ?? ''))}`),
  ishastra_executive_report: async () => callApi('/api/reports/executive'),
};

/** Run one tool and shape it as an MCP tool result. */
export async function runTool(name, args) {
  const handler = HANDLERS[name];
  if (!handler) return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
  const { status, json } = await handler(args || {});
  const isError = status >= 400;
  const text = JSON.stringify(isError ? { status, error: json } : json, null, 2);
  return { content: [{ type: 'text', text }], isError };
}

export function createServer() {
  const server = new Server({ name: 'ishastra', version: '1.0.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => runTool(req.params.name, req.params.arguments));
  return server;
}

async function main() {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`ishastra-mcp failed to start: ${err?.message || err}\n`);
    process.exit(1);
  });
}
