#!/usr/bin/env node
// IshAstra MCP server. Entrypoint: `node mcp/server.mjs` (or `npm run mcp`),
// launched by an MCP client (Claude Desktop, Cursor, etc.) over stdio. It is a
// THIN AUTHENTICATED CLIENT of IshAstra's own HTTP API — it holds only an API
// key and forwards each tool call to an /api/assess endpoint, so IshAstra's
// requireAuth -> requirePermission(ASSESS_RUN) -> scope gate decides every
// action. No arbitrary-command tool, no privileged in-process path. Request
// construction and the no-bypass guarantee live in ./requests.mjs.
import { readFileSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { resolveConfig, callIshastra, createCallGuard } from './requests.mjs';

const config = resolveConfig(); // throws unless ISHASTRA_API_KEY is set — never runs unauthenticated

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const server = new McpServer({ name: 'ishastra', version });

const reply = (result) => ({
  content: [{ type: 'text', text: JSON.stringify(result.data, null, 2) }],
  isError: !result.ok, // surfaces server-side 401/403 scope/permission denials to the agent
});

const guard = createCallGuard(); // per-session hard call cap + loop guard (operator-tunable via env)
const call = async (tool, args) => {
  guard(tool, args); // throws a clear message when a runaway/looping session exceeds the limits
  return reply(await callIshastra(config, tool, args));
};

server.registerTool(
  'run_assessment',
  {
    description:
      'Run an authorized, non-destructive, scope-gated IshAstra assessment of a target. Authorization, scope and approval are enforced by the IshAstra server; out-of-scope or unpermitted requests are rejected. profile defaults to "quick-evidence".',
    inputSchema: {
      target: z.string(),
      profile: z.string().optional(),
      policy_id: z.string().optional(),
      async: z.boolean().optional(),
    },
  },
  async (args) => call('run_assessment', args),
);

server.registerTool(
  'get_assessment',
  { description: 'Get one assessment job by id.', inputSchema: { job_id: z.string() } },
  async (args) => call('get_assessment', args),
);

server.registerTool(
  'get_assessment_sarif',
  { description: "Get an assessment job's findings as a SARIF report.", inputSchema: { job_id: z.string() } },
  async (args) => call('get_assessment_sarif', args),
);

server.registerTool(
  'get_assessment_report',
  { description: "Get an assessment job's actionable remediation report (the signed executive report scoped to that job; HTML with format=html, else JSON).", inputSchema: { job_id: z.string() } },
  async (args) => call('get_assessment_report', args),
);

server.registerTool(
  'list_assessments',
  {
    description: "List assessment jobs visible to this API key's workspace.",
    inputSchema: { state: z.string().optional(), q: z.string().optional() },
  },
  async (args) => call('list_assessments', args),
);

server.registerTool(
  'get_scope',
  { description: "Show the targets currently in scope for this API key's workspace.", inputSchema: {} },
  async () => call('get_scope', {}),
);

server.registerTool(
  'check_scope',
  { description: 'Check whether a target is in scope and authorized, WITHOUT running anything. Use before run_assessment to avoid an out-of-scope rejection.', inputSchema: { target: z.string() } },
  async (args) => call('check_scope', args),
);

server.registerTool(
  'list_policies',
  { description: 'List assessment policies visible to this workspace.', inputSchema: {} },
  async () => call('list_policies', {}),
);

server.registerTool(
  'get_policy',
  { description: 'Get one assessment policy by id.', inputSchema: { policy_id: z.string() } },
  async (args) => call('get_policy', args),
);

await server.connect(new StdioServerTransport());
