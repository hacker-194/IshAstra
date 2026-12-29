# IshAstra MCP server

Lets an AI agent (Claude Desktop, Cursor, VS Code, etc.) drive IshAstra's
**authorized, non-destructive, scope-gated** assessments over the Model Context
Protocol.

## Security model (read this first)

The MCP server is a **thin authenticated client** of IshAstra's own HTTP API. It
holds only an API key and forwards each tool call to an `/api/assess` endpoint,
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
| `run_assessment` | `POST /api/assess` | `target` required; `profile` defaults to `quick-evidence`; scope-gated server-side |
| `get_assessment` | `GET /api/assess/:job_id` | one job |
| `get_assessment_sarif` | `GET /api/assess/:job_id/sarif` | findings as SARIF |
| `get_assessment_report` | `GET /api/assess/:job_id/report` | actionable remediation report (signed) |
| `list_assessments` | `GET /api/assess` | jobs in the key's workspace |
