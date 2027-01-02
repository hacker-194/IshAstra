import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import tls from 'node:tls';
import { SLA_DAYS } from './adapters.js';
import { scanTarget } from './scanner.js';
import { replaceScope } from './scope_gate.js';

// The scanned sites may be hostile. So the scanner can run apart from the server, without its secrets and without a way to the database.
// Each scan has a connection of its own. The server sends lines of JSON: the job, then every change of the scope, or why the scan was cancelled.
// The scanner answers once, with the result. A scan ends when its connection does.
export async function serveScans(socketPath) {
  fs.rmSync(socketPath, { force: true });
  const server = net.createServer((socket) => {
    const controller = new AbortController();
    const stop = (reason) => controller.abort(new DOMException(reason, 'AbortError'));
    let scope;
    let unread = '';
    const receive = async ({ job, scopeDoc, cancelled }) => {
      if (cancelled) return stop(cancelled);
      if (scopeDoc) return replaceScope(scope, scopeDoc);
      scope = job.scopeDoc;
      tls.setDefaultCACertificates?.([...tls.getCACertificates('bundled'), ...job.ca]);
      const result = await scanTarget(job, controller.signal).catch((err) => ({ error: err.message }));
      return socket.end(JSON.stringify(result));
    };
    socket.on('error', () => {}).on('close', () => stop('The connection to the server ended.'));
    socket.setEncoding('utf8').on('data', (text) => {
      const lines = (unread + text).split('\n');
      unread = lines.pop();
      for (const line of lines) receive(JSON.parse(line));
    });
  });
  await once(server.listen(socketPath), 'listening');
}

async function connect(socketPath, signal) {
  for (let seconds = 0; ; seconds += 1) {
    const socket = net.connect(socketPath);
    try {
      await once(socket, 'connect', { signal });
      return socket;
    } catch (err) {
      socket.destroy();
      if (seconds === 30) throw new Error(`The scanner does not answer (${err.code}).`, { cause: err });
      await sleep(1000, null, { signal });
    }
  }
}

const MAX_ANSWER_LENGTH = 8 * 1024 * 1024;

async function ask(socketPath, job, { signal, onConnected }) {
  const socket = await connect(socketPath, signal);
  const send = (message) => socket.write(`${JSON.stringify(message)}\n`);
  const cancel = () => {
    send({ cancelled: signal.reason.message });
    setTimeout(() => socket.destroy(), 10_000).unref();
  };
  send({ job: { ...job, ca: tls.getCACertificates?.('extra') ?? [] } });
  signal.addEventListener('abort', cancel);
  if (signal.aborted) cancel();
  onConnected((scopeDoc) => send({ scopeDoc }));
  let answer = '';
  try {
    for await (const text of socket.setEncoding('utf8')) {
      answer += text;
      if (answer.length > MAX_ANSWER_LENGTH) break;
    }
  } finally {
    signal.removeEventListener('abort', cancel);
  }
  return answer;
}

// An update restarts the scanner, so a scan that was lost is sent once more.
export async function requestScan(socketPath, job, options) {
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const answer = await ask(socketPath, job, options).catch((err) => {
      if (!options.signal.aborted && !err.syscall) throw err;
      return '';
    });
    if (answer) return readResult(answer, job.adapterIds);
    if (options.signal.aborted) return { httpProbe: null, signInSent: false, runs: {}, findings: [], blocked: [] };
    console.warn('[Scanner] It stopped during a scan.');
  }
  throw new Error('The scanner stopped twice before the scan was finished. Look at its log.');
}

const PROBE = {
  target: 'string', mode: 'string', reason: 'string', ok: 'boolean', blocked: 'boolean', https_ok: 'boolean', login_form: 'boolean', tls_error: 'string',
  checked_at: 'number', elapsed_ms: 'number', requests: 'number', status_code: 'number', unknown_page_status: 'number', headers_score: 'number',
};
const CHALLENGE = { provider: 'string', status_code: 'number', retry_after: 'number' };
const RUN = { state: 'string', elapsed_ms: 'number', requests: 'number', detail: 'string', capped: 'boolean' };
const UNDECIDED = { title: 'string', reason: 'string' };
const FINDING = {
  check: 'string', title: 'string', severity: 'string', category: 'string', cwe: 'string', confidence: 'string', verification: 'string', evidence: 'string', remediation: 'string',
};
const BLOCKED = { kind: 'string', target: 'string', reason: 'string' };
const MAX_FINDINGS = 2000;

function mustBe(condition, text) {
  if (!condition) throw new TypeError(text);
}

function pick(value, types) {
  const known = Object.entries(types).filter(([name]) => value[name] !== undefined);
  for (const [name, type] of known) mustBe(value[name] === null || typeof value[name] === type, `${name} is not a ${type}`);
  return Object.fromEntries(known.map(([name]) => [name, value[name]]));
}

function readRun({ undecided, ...run }) {
  return { ...pick(run, RUN), ...(undecided && { undecided: undecided.map((item) => pick(item, UNDECIDED)) }) };
}

function readProbe({ headers, challenge, redirect_chain: redirects, ...probe }) {
  const { protocol } = new URL(probe.target);
  mustBe(['http:', 'https:'].includes(protocol), 'the address is not a web address');
  mustBe(Object.values(headers ?? {}).every((value) => Object(value) !== value), 'a header is not plain');
  return {
    ...pick(probe, PROBE),
    ...(headers && { headers }),
    ...(challenge && { challenge: pick(challenge, CHALLENGE) }),
    ...(redirects && { redirect_chain: redirects.map(String) }),
  };
}

// A hostile site that takes over the scanner can falsify a result, but it must not write anything else into the records of the server.
function readResult(answer, adapterIds) {
  let error;
  try {
    const result = JSON.parse(answer);
    ({ error } = result);
    mustBe(result.findings.length <= MAX_FINDINGS, 'too many findings');
    return {
      httpProbe: result.httpProbe && readProbe(result.httpProbe),
      signInSent: result.signInSent === true,
      runs: Object.fromEntries(adapterIds.filter((id) => result.runs[id]).map((id) => [id, readRun(result.runs[id])])),
      findings: result.findings.map((reported) => {
        const finding = pick(reported, FINDING);
        mustBe(adapterIds.includes(finding.check) && finding.title && finding.category && finding.evidence && Object.hasOwn(SLA_DAYS, finding.severity), 'a finding is incomplete');
        mustBe(/^(?:live_scanner$|external_)/.test(finding.verification), 'only a person or a retest can judge a finding');
        return finding;
      }),
      blocked: result.blocked.map((event) => pick(event, BLOCKED)),
    };
  } catch (err) {
    throw new Error(error ? `The scan failed: ${String(error).slice(0, 300)}` : `The answer of the scanner cannot be used (${err.message.slice(0, 100)}).`, { cause: err });
  }
}
