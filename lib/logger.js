import { format } from 'node:util';
import { redactValue } from './error_monitor.js';

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };
const CONSOLE_LEVELS = { debug: 'debug', log: 'info', info: 'info', warn: 'warn', error: 'error' };
const TAG_RE = /^\[([A-Za-z][\w .-]{0,40})\]\s*/;

export function logSettings(env = process.env) {
  const formatRaw = String(env.ISHASTRA_LOG_FORMAT || '').trim().toLowerCase();
  const levelRaw = String(env.ISHASTRA_LOG_LEVEL || '').trim().toLowerCase();
  const accessRaw = String(env.ISHASTRA_ACCESS_LOG || '').trim().toLowerCase();
  const json = formatRaw === 'json';
  return {
    format: json ? 'json' : 'text',
    level: Object.hasOwn(LEVELS, levelRaw) ? levelRaw : 'info',
    accessLog: accessRaw ? ['1', 'true', 'on', 'yes'].includes(accessRaw) : json,
  };
}

function parseEmbeddedJson(text) {
  if (typeof text !== 'string' || text[0] !== '{') return null;
  try {
    const value = JSON.parse(text);
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

export function createLogger({
  format: outputFormat = 'text',
  level = 'info',
  service = 'ishastra',
  version = '',
  write = (stream, line) => stream.write(line),
  stdout = process.stdout,
  stderr = process.stderr,
  now = () => new Date(),
} = {}) {
  const threshold = LEVELS[level] ?? LEVELS.info;

  function emit(lvl, msgOrArgs, fields = {}) {
    if ((LEVELS[lvl] ?? LEVELS.info) < threshold) return;
    const stream = LEVELS[lvl] >= LEVELS.warn ? stderr : stdout;
    const args = Array.isArray(msgOrArgs) ? msgOrArgs : [msgOrArgs];
    if (outputFormat !== 'json') {
      const extra = Object.keys(fields).length ? ` ${JSON.stringify(redactValue(fields))}` : '';
      write(stream, `${format(...args)}${extra}\n`);
      return;
    }
    const embedded = args.length === 1 ? parseEmbeddedJson(args[0]) : null;
    let msg = embedded ? String(embedded.message ?? embedded.type ?? '') : format(...args);
    let component;
    const tag = TAG_RE.exec(msg);
    if (tag) {
      component = tag[1];
      msg = msg.slice(tag[0].length);
    }
    const record = {
      time: now().toISOString(),
      level: lvl,
      service,
      ...(version ? { version } : {}),
      ...(component ? { component } : {}),
      msg: redactValue(msg),
      ...(embedded ? redactValue(embedded) : {}),
      ...redactValue(fields),
    };
    write(stream, `${JSON.stringify(record)}\n`);
  }

  return {
    format: outputFormat,
    level,
    debug: (msg, fields) => emit('debug', msg, fields),
    info: (msg, fields) => emit('info', msg, fields),
    warn: (msg, fields) => emit('warn', msg, fields),
    error: (msg, fields) => emit('error', msg, fields),
    emit,
  };
}

export function installConsoleLogger(logger, target = console) {
  const original = {};
  for (const [method, lvl] of Object.entries(CONSOLE_LEVELS)) {
    original[method] = target[method];
    target[method] = (...args) => logger.emit(lvl, args);
  }
  return () => Object.assign(target, original);
}

// Without the query string, because it can carry tokens.
export function accessLogMiddleware(logger, { quietPaths = ['/api/health', '/api/ready', '/metrics'] } = {}) {
  return (req, res, next) => {
    const start = process.hrtime.bigint();
    res.on('finish', () => {
      const path = String(req.originalUrl || req.url || '').split('?')[0].slice(0, 200);
      const quiet = quietPaths.includes(path) && res.statusCode < 400;
      const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
      const fields = {
        type: 'access',
        method: req.method,
        path,
        route: req.route?.path ? `${req.baseUrl || ''}${req.route.path}` : undefined,
        status: res.statusCode,
        duration_ms: Math.round(durationMs * 10) / 10,
        bytes: Number(res.getHeader('content-length')) || undefined,
        request_id: req.requestId || undefined,
        tenant_id: req.tenant?.tenant_id || undefined,
      };
      const lvl = quiet ? 'debug' : res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
      logger.emit(lvl, `[HTTP] ${req.method} ${path} ${res.statusCode}`, fields);
    });
    next();
  };
}
