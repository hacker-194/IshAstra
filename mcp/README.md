# IshAstra MCP server

Lets an AI agent (MCP-compatible clients such as Cursor, VS Code, etc.) drive IshAstra's
**authorized, non-destructive, scope-gated** assessments over the Model Context
Protocol.

## Security model (read this first)

The MCP server is a **thin authenticated client** of IshAstra's own HTTP API. It
holds only an API key and forwards each tool call to an auth- and scope-gated `/api` endpoint,
so IshAstra enforces `requireAuth` → `requirePermission(assess:run)` → the scope
gate on **every** call. There is **no** arbitrary-command tool and **no**
privileged in-process path: an out-of-scope target or an under-permissioned key
is rejected by the server, exactly as for any other client. Authorization cannot
be bypassed through this server because it never makes an unauthenticated or
un-scoped request (see `requests.mjs`).

Use a **least-privilege API key** (an `operator`/`approver` key scoped to one
workspace), never the master key.

## Run it

```bash
npm install                     # installs @modelcontextprotocol/sdk + zod
ISHASTRA_URL=http://127.0.0.1:3000 \
ISHASTRA_API_KEY=<your-least-privilege-key> \
  npm run mcp                   # == node mcp/server.mjs (stdio)
```

`ISHASTRA_API_KEY` is required — the server refuses to start without it.
`ISHASTRA_URL` defaults to `http://127.0.0.1:3000`.

## Client config (example)

```json
{
  "mcpServers": {
    "ishastra": {
      "command": "node",
      "args": ["/path/to/IshAstra/mcp/server.mjs"],
      "env": {
        "ISHASTRA_URL": "http://127.0.0.1:3000",
        "ISHASTRA_API_KEY": "<your-least-privilege-key>"
      }
    }
  }
}
```

## Tools

| Tool | IshAstra endpoint | Notes |
|------|-------------------|-------|
| `run_assessment` | `POST /api/assess` | `target` required; `profile` defaults to `full`; scope-gated server-side. It answers after the scan, or at once with `async: true` |
| `get_assessment` | `GET /api/assess/:job_id` | one job |
| `get_assessment_sarif` | `GET /api/assess/:job_id/sarif` | findings as SARIF |
| `get_assessment_report` | `GET /api/assess/:job_id/report` | actionable remediation report (signed) |
| `list_assessments` | `GET /api/assess` | jobs in the key's workspace |
| `get_scope` | `GET /api/scope` | targets currently in scope (read-only) |
| `check_scope` | `POST /api/scope/check` | is a target in scope? validates only, runs nothing |
| `list_policies` | `GET /api/policies` | assessment policies in the workspace |
| `get_policy` | `GET /api/policies/:policy_id` | one policy |

A scan can take several minutes, and many clients wait only one minute for a tool. Ask your agent to use `async: true`; it then gets the result with `get_assessment`.

All tools are read-only except `run_assessment` (which is itself scope- and permission-gated). There is no scope/policy **write** tool and no arbitrary-command tool, by design.

### Session guardrails

The server stops a runaway or looping agent on its own, in addition to the server-side rate limits: at most `ISHASTRA_MCP_MAX_CALLS` tool calls per session (default 100) and at most `ISHASTRA_MCP_MAX_REPEAT` identical back-to-back calls (default 20). Raise either env var to allow more.
