# Standalone Scope Gate (`lib/scope_gate.js`)

`lib/scope_gate.js` has zero third-party dependencies and can be imported directly in Node.js CLI scripts, CI pre-flight checks, or custom workflows without starting Express or connecting to PostgreSQL.

## Exports

- `loadScopeFromFile(baseDir, scopeFileEnv?)` — Safely reads and parses a JSON scope file (`ISHASTRA_SCOPE_FILE` or `scope.example.json`), returning `{ source, doc }` (`doc: null` on missing or invalid JSON).
- `hostMatchesPattern(host, pattern)` — Normalizes case, trailing dots, and IPv6 brackets and checks exact or `*.domain` wildcard matches.
- `checkScopeGate(targetUrl, scopeDoc)` — Evaluates protocol, host exclusions/inclusions, and `allowed_ports`, returning `{ allowed, host?, port?, protocol?, reason? }`.

## Example

```js
import { checkScopeGate, loadScopeFromFile } from './lib/scope_gate.js';

const { doc } = loadScopeFromFile(process.cwd(), 'examples/scopes/staging-web.scope.json');
const verdict = checkScopeGate('https://unauthorized-external.example.org/', doc);

if (!verdict.allowed) {
  console.error('Blocked by Scope Gate:', verdict.reason);
  process.exit(2);
}
```

Run `npm test` to verify all standalone Scope Gate assertions in `tests/scope_gate.test.js`.
