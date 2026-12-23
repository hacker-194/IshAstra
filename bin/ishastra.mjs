#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));

function runNodeScript(args, extraEnv = {}) {
  const child = spawn(process.execPath, args, {
    cwd: ROOT_DIR,
    env: { ...process.env, ...extraEnv },
    stdio: 'inherit',
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill(sig);
      }
    });
  }
  child.on('exit', (code, signal) => {
    if (signal) process.exit(1);
    process.exit(code ?? 0);
  });
}

const cmd = (process.argv[2] || 'start').toLowerCase();

if (cmd === 'version' || cmd === '--version' || cmd === '-v') {
  console.log(`ishastra v${pkg.version}`);
  process.exit(0);
}

if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
  console.log([
    `IshAstra CLI v${pkg.version}`,
    '',
    'Usage:',
    '  ishastra start       Start the IshAstra server (PORT defaults to 3000)',
    '  ishastra demo        Run the self-contained localhost pilot verification workflow',
    '  ishastra preflight   Check secrets, scope config, Firebase config, and Postgres schema',
    '  ishastra version     Print version',
  ].join('\n'));
  process.exit(0);
}

if (cmd === 'start') {
  runNodeScript(['--import', 'tsx/esm', 'server.js']);
} else if (cmd === 'demo') {
  runNodeScript(['examples/scripts/pilot-flow-demo.mjs']);
} else if (cmd === 'preflight') {
  runNodeScript(['scripts/preflight.mjs', ...process.argv.slice(3)]);
} else {
  console.error(`Unknown command '${cmd}'. Run 'ishastra help' for usage.`);
  process.exit(2);
}
