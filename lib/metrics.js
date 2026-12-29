import crypto from 'node:crypto';
import { monitorEventLoopDelay } from 'node:perf_hooks';

// A small Prometheus exporter with no dependency. It is off unless ISHASTRA_METRICS_TOKEN
// is set, and then answers only a scraper that sends that token as a bearer token.

const DURATION_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];
const MAX_ROUTES = 300;

function escapeLabel(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');
}

function labelText(labels) {
  const parts = Object.entries(labels).map(([k, v]) => `${k}="${escapeLabel(v)}"`);
  return parts.length ? `{${parts.join(',')}}` : '';
}

export function metricsToken(env = process.env) {
  return String(env.ISHASTRA_METRICS_TOKEN || '').trim();
}

export function createMetrics({ version = '', gauges = () => ({}) } = {}) {
  const requests = new Map();
  const durations = new Map();
  let inFlight = 0;
  const loopDelay = monitorEventLoopDelay({ resolution: 20 });
  loopDelay.enable();

  function routeLabel(req) {
    if (!req.route?.path) return 'unmatched';
    const route = `${req.baseUrl || ''}${req.route.path}`;
    if (durations.has(route) || durations.size < MAX_ROUTES) return route;
    return 'other';
  }

  function observe(req, res, seconds) {
    const route = routeLabel(req);
    const status = `${Math.floor(res.statusCode / 100)}xx`;
    const key = `${req.method}\u0000${route}\u0000${status}`;
    requests.set(key, (requests.get(key) || 0) + 1);
    let hist = durations.get(route);
    if (!hist) {
      hist = { counts: new Array(DURATION_BUCKETS.length).fill(0), sum: 0, count: 0 };
      durations.set(route, hist);
    }
    for (let i = 0; i < DURATION_BUCKETS.length; i += 1) {
      if (seconds <= DURATION_BUCKETS[i]) hist.counts[i] += 1;
    }
    hist.sum += seconds;
    hist.count += 1;
  }

  function middleware(req, res, next) {
    const start = process.hrtime.bigint();
    inFlight += 1;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      inFlight -= 1;
      observe(req, res, Number(process.hrtime.bigint() - start) / 1e9);
    };
    res.on('finish', finish);
    res.on('close', finish);
    next();
  }

  function render() {
    const lines = [];
    const add = (name, type, help, samples) => {
      lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
      for (const [labels, value] of samples) lines.push(`${name}${labelText(labels)} ${Number.isFinite(value) ? value : 0}`);
    };

    add('ishastra_build_info', 'gauge', 'Version of the running server.', [[{ version }, 1]]);
    add('ishastra_http_requests_total', 'counter', 'HTTP requests by method, route and status class.',
      [...requests].map(([key, value]) => {
        const [method, route, status] = key.split('\u0000');
        return [{ method, route, status }, value];
      }));
    lines.push('# HELP ishastra_http_request_duration_seconds Time to answer an HTTP request.',
      '# TYPE ishastra_http_request_duration_seconds histogram');
    for (const [route, hist] of durations) {
      DURATION_BUCKETS.forEach((le, i) => lines.push(`ishastra_http_request_duration_seconds_bucket${labelText({ route, le })} ${hist.counts[i]}`));
      lines.push(`ishastra_http_request_duration_seconds_bucket${labelText({ route, le: '+Inf' })} ${hist.count}`);
      lines.push(`ishastra_http_request_duration_seconds_sum${labelText({ route })} ${hist.sum}`);
      lines.push(`ishastra_http_request_duration_seconds_count${labelText({ route })} ${hist.count}`);
    }
    add('ishastra_http_requests_in_flight', 'gauge', 'HTTP requests being answered now.', [[{}, inFlight]]);

    for (const [name, spec] of Object.entries(gauges() || {})) {
      if (!/^[a-z_][a-z0-9_]*$/.test(name)) continue;
      add(name, spec.type || 'gauge', spec.help || name, [[spec.labels || {}, Number(spec.value)]]);
    }

    const mem = process.memoryUsage();
    const cpu = process.cpuUsage();
    add('process_resident_memory_bytes', 'gauge', 'Resident memory size in bytes.', [[{}, mem.rss]]);
    add('nodejs_heap_used_bytes', 'gauge', 'V8 heap in use, in bytes.', [[{}, mem.heapUsed]]);
    add('process_cpu_seconds_total', 'counter', 'User and system CPU time in seconds.', [[{}, (cpu.user + cpu.system) / 1e6]]);
    add('process_uptime_seconds', 'gauge', 'Seconds since the process started.', [[{}, process.uptime()]]);
    add('nodejs_eventloop_delay_p99_seconds', 'gauge', '99th percentile of the event loop delay since the last scrape.',
      [[{}, loopDelay.percentile(99) / 1e9]]);
    loopDelay.reset();
    return `${lines.join('\n')}\n`;
  }

  function handler(token) {
    const expected = Buffer.from(token);
    return (req, res) => {
      const given = Buffer.from(String(req.get('authorization') || '').replace(/^Bearer\s+/i, '').trim());
      const ok = given.length === expected.length && crypto.timingSafeEqual(given, expected);
      if (!ok) {
        res.setHeader('WWW-Authenticate', 'Bearer');
        return res.status(401).json({ detail: 'A valid metrics token is required' });
      }
      res.setHeader('Cache-Control', 'no-store');
      res.type('text/plain; version=0.0.4; charset=utf-8').send(render());
    };
  }

  return { middleware, render, handler, stop: () => loopDelay.disable() };
}
