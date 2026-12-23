import crypto from 'node:crypto';
import { canonicalJson } from './audit_chain.js';

const MAX_IMPORT_BYTES = 2 * 1024 * 1024;
const MAX_IMPORT_RESULTS = 5000;
const SEVERITY_MAP = {
  critical: 'critical',
  high: 'high',
  error: 'high',
  medium: 'medium',
  warning: 'medium',
  warn: 'medium',
  low: 'low',
  note: 'low',
};

const sha256 = (content) => crypto.createHash('sha256').update(String(content)).digest('hex');
const text = (value, maxLength) => (['string', 'number'].includes(typeof value) ? String(value).trim().slice(0, maxLength) : '');
const plain = (html) => text(html).replace(/<[^<>]*>/g, '');
const toSeverity = (raw) => SEVERITY_MAP[text(raw).toLowerCase()] ?? 'info';
const toCwe = (raw) => { const [, id] = /cwe-0*(\d+)/i.exec(text(raw)) ?? []; return id ? `CWE-${id}` : null; };

/** A file that is not what the user said it is. The message is shown to them. */
class ImportError extends Error {}

function requireResult(ok, tool) {
  if (!ok) throw new ImportError(`an entry is not a ${tool} result`);
}

/** Each parser returns results: { rule, place, title, severity, asset, location, ... }; place tells apart results of one rule on one asset. */
function toFinding(tenantId, sourceTool, fileSha256, result) {
  const asset = text(result.asset, 300) || 'unknown';
  const rule = text(result.rule, 120) || 'finding';
  const severity = toSeverity(result.severity);
  const identity = [tenantId, sourceTool, rule, asset, ...(result.place ? [result.place] : [])].join('|');
  return {
    fingerprint: `imp_${sha256(identity).slice(0, 16)}`,
    tenant_id: tenantId,
    source_tool: sourceTool,
    source_file_sha256: fileSha256,
    rule_id: rule,
    title: text(result.title, 200) || rule,
    severity,
    category: sourceTool,
    asset,
    location: text(result.location, 500) || asset,
    description: text(result.description, 2000),
    cwe: result.cwe,
    remediation: text(result.remediation, 1000),
    evidence: result.evidence,
    evidence_hash: sha256(canonicalJson({ source_tool: sourceTool, rule_id: rule, asset, severity, evidence: result.evidence })),
    verification: 'imported',
  };
}

function parseNuclei(raw) {
  let rows;
  try {
    rows = [JSON.parse(raw)].flat();
  } catch {
    rows = raw.split('\n').filter((line) => line.trim()).map((line, i) => { // JSON Lines
      try {
        return JSON.parse(line);
      } catch {
        throw new ImportError(`line ${i + 1} is not valid JSON`);
      }
    });
  }
  return rows.filter((row) => row?.['matcher-status'] !== false).map((row) => {
    const template = row?.['template-id'] ?? row?.templateID;
    requireResult(template && row.info, 'Nuclei');
    const matcher = text(row['matcher-name'], 100);
    const asset = row['matched-at'] || row.host || row.url;
    const name = text(row.info.name) || text(template);
    return {
      rule: template,
      place: matcher,
      title: matcher ? `${name} (${matcher})` : name,
      severity: row.info.severity,
      asset,
      description: row.info.description,
      cwe: toCwe([row.info.classification?.['cwe-id']].flat()[0]),
      remediation: row.info.remediation,
      evidence: {
        template_id: text(template),
        matcher_name: matcher || null,
        matched_at: text(asset) || null,
        extracted_results: [row['extracted-results'] ?? []].flat().slice(0, 10).map((value) => text(value, 500)),
      },
    };
  });
}

const XML_ENTITIES = { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' };

function readXmlAttributes(tag) {
  const attributes = {};
  for (const [, name, a, b] of tag.matchAll(/(?<![\w:-])([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
    attributes[name] = (a ?? b).replace(/&(?:(lt|gt|quot|apos|amp)|#(\d{1,7}));/g, (whole, entity, code) => XML_ENTITIES[entity] ?? (code <= 0x10ffff ? String.fromCodePoint(code) : whole));
  }
  return attributes;
}

const EXPOSED_SERVICE_PORTS = new Set(['21', '23', '445', '3389', '5432', '6379', '27017']);

function parseNmap(raw) {
  const [declaration] = /<!\s*(?:ENTITY|DOCTYPE(?!\s+nmaprun\s*>))/i.exec(raw) ?? [];
  if (declaration) throw new ImportError('XML ENTITY and external DOCTYPE declarations are refused');
  if (!raw.includes('<nmaprun')) throw new ImportError('this is not an Nmap XML report');

  const results = [];
  let host = null;
  let port = null;
  for (const tag of raw.split('<')) { // no nested structures are needed, so one pass over the tags is enough
    const [name] = /^\/?\w*/.exec(tag);
    if (name === 'host') host = { address: '', hostname: '' };
    else if (name === '/host') host = null;
    else if (!host) continue;
    else if (name === 'address') {
      const { addr, addrtype } = readXmlAttributes(tag);
      if (addrtype !== 'mac') host.address ||= addr;
    } else if (name === 'hostname') host.hostname ||= readXmlAttributes(tag).name;
    else if (name === 'port') port = { ...readXmlAttributes(tag), state: '', service: {} };
    else if (port && name === 'state') port.state = readXmlAttributes(tag).state;
    else if (port && name === 'service') port.service = readXmlAttributes(tag);
    else if (port && name === '/port') {
      if (port.state === 'open') results.push(describePort(host, port));
      port = null;
    }
  }
  return results;
}

function describePort({ address, hostname }, { portid, protocol = 'tcp', state, service }) {
  const label = hostname || address;
  const { name = 'unknown', product = '', version = '' } = service;
  const exposed = EXPOSED_SERVICE_PORTS.has(portid);
  return {
    rule: `open-port-${protocol}-${portid}`,
    title: `Open ${protocol.toUpperCase()} port ${portid} (${name})`,
    severity: exposed ? 'medium' : 'info',
    asset: `${label?.includes(':') ? `[${label}]` : label}:${portid}`,
    description: `Nmap discovered open port ${portid}/${protocol} running ${[name, product, version].filter(Boolean).join(' ')}.`,
    cwe: null,
    remediation: exposed
      ? 'Restrict exposure of administrative/database ports behind VPN or firewall allowlists.'
      : 'Confirm the exposed service is required and patched.',
    evidence: { address, hostname: label, port: Number(portid), protocol, state, service: name, product, version },
  };
}

const ZAP_RISKS = { 0: 'info', 1: 'low', 2: 'medium', 3: 'high' };
const SEVERITY_ORDER = ['info', 'low', 'medium', 'high'];

/** Reads the JSON report ({ site: [{ alerts: [{ instances }] }] }) and the answer of the ZAP API ({ alerts: [{ url }] }). */
function parseZap(raw) {
  const doc = JSON.parse(raw);
  if (!doc?.site && !Array.isArray(doc?.alerts)) throw new ImportError('this is not a ZAP JSON report');
  const alerts = doc.site
    ? [doc.site].flat().flatMap((site) => {
        requireResult(site, 'ZAP');
        return (site.alerts ?? []).map((alert) => ({ ...alert, site: site['@name'] ?? site.name, uris: [alert?.instances ?? []].flat().map((instance) => instance?.uri) }));
      })
    : doc.alerts.map((alert) => ({ ...alert, site: URL.canParse(alert?.url) ? new URL(alert.url).origin : alert?.url, uris: [alert?.url] }));

  // One finding for each kind of alert on a site, as in the reports of ZAP itself.
  const groups = Map.groupBy(alerts.filter((alert) => !['0', 'False Positive'].includes(text(alert.confidence))), (alert) => {
    requireResult(alert.name ?? alert.alert, 'ZAP');
    return `${text(alert.site)}|${text(alert.alertRef ?? alert.pluginid ?? alert.pluginId ?? alert.name)}`;
  });
  return [...groups.values()].map((group) => {
    const [first] = group;
    const severities = group.map((alert) => ZAP_RISKS[alert.riskcode] ?? toSeverity(alert.risk));
    const locations = [...new Set(group.flatMap((alert) => alert.uris).map((uri) => text(uri, 500)).filter(Boolean))].sort();
    return {
      rule: first.alertRef ?? first.pluginid ?? first.pluginId ?? first.name,
      title: first.alert ?? first.name,
      severity: SEVERITY_ORDER.findLast((severity) => severities.includes(severity)),
      asset: first.site,
      location: locations[0],
      description: plain(first.desc ?? first.description),
      cwe: Number(first.cweid) > 0 ? `CWE-${Number(first.cweid)}` : null,
      remediation: plain(first.solution),
      evidence: { confidence: text(first.confidence) || null, location_count: locations.length, locations: locations.slice(0, 20) },
    };
  });
}

/** The CVSS-like score of a rule says more than the level, which knows only error, warning and note. */
function sarifSeverity(result, rule) {
  if (result.kind && result.kind !== 'fail') return 'info';
  const score = Number(result.properties?.['security-severity'] ?? rule.properties?.['security-severity']);
  if (score > 0) return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  return result.level ?? rule.defaultConfiguration?.level ?? 'warning';
}

const isActiveSarifResult = ({ kind, baselineState, suppressions }) => !['pass', 'notApplicable'].includes(kind)
  && baselineState !== 'absent'
  && !(suppressions?.length && suppressions.every(({ status = 'accepted' }) => status === 'accepted'));

function parseSarif(raw) {
  const doc = JSON.parse(raw);
  if (!Array.isArray(doc?.runs)) throw new ImportError('this is not a SARIF document: it has no list of runs');
  return doc.runs.flatMap((run) => {
    requireResult(run, 'SARIF');
    const { driver, extensions = [] } = run.tool ?? {};
    const rules = new Map([driver, ...extensions].flatMap((component) => component?.rules ?? []).map((rule) => [rule.id, rule]));
    const results = run.results ?? [];
    for (const result of results) requireResult(result, 'SARIF');
    return results.filter(isActiveSarifResult).map((result) => {
      const ruleId = result.ruleId ?? result.rule?.id ?? driver?.rules?.[result.ruleIndex]?.id;
      const rule = rules.get(ruleId) ?? {};
      const message = text(result.message?.text);
      const [place] = result.locations ?? [];
      const asset = place?.physicalLocation?.artifactLocation?.uri ?? place?.logicalLocations?.[0]?.fullyQualifiedName;
      const { startLine, startColumn } = place?.physicalLocation?.region ?? {};
      const known = result.partialFingerprints ?? {};
      return {
        rule: ruleId,
        // The tool's own fingerprint survives moved code; without one, the position and the message have to do.
        place: Object.keys(known).length ? canonicalJson(known) : [startLine, startColumn, message].filter(Boolean).join(':'),
        title: rule.shortDescription?.text ?? (message || ruleId),
        severity: sarifSeverity(result, rule),
        asset,
        location: startLine ? `${asset}:${startLine}` : asset,
        description: message || rule.fullDescription?.text,
        cwe: toCwe([rule.properties?.tags ?? []].flat().find(toCwe)),
        remediation: rule.help?.text,
        evidence: { tool_name: text(driver?.name) || 'sarif', rule_id: text(ruleId), location: text(asset), line: startLine ?? null, partial_fingerprints: known },
      };
    });
  });
}

const PARSERS = { nuclei: parseNuclei, nmap: parseNmap, zap: parseZap, sarif: parseSarif };
const ALIASES = { 'nmap-xml': 'nmap', 'owasp-zap': 'zap' };

export function importScannerResults({ format, content, tenantId = 'default' }) {
  const refuse = (detail, status = 400) => ({ ok: false, status, detail });
  const raw = typeof content === 'string' ? content : JSON.stringify(content ?? '');
  const requested = String(format || '').trim().toLowerCase();
  const tool = ALIASES[requested] ?? requested;
  if (!Object.hasOwn(PARSERS, tool)) return refuse(`Unsupported format '${requested}'. Use nuclei, nmap, zap, or sarif.`);
  if (!raw.trim()) return refuse('Import payload content is empty');
  if (Buffer.byteLength(raw, 'utf8') > MAX_IMPORT_BYTES) return refuse('Import payload exceeds 2MB limit', 413);

  let results;
  try {
    results = PARSERS[tool](raw);
  } catch (err) {
    const cause = err instanceof ImportError ? err.message : err instanceof SyntaxError ? 'it is not valid JSON' : 'its structure is not as expected';
    return refuse(`Failed to parse ${tool} results: ${cause}.`);
  }
  if (results.length > MAX_IMPORT_RESULTS) {
    return refuse(`The file contains ${results.length} results; at most ${MAX_IMPORT_RESULTS} can be imported at once. Split it or filter it by severity.`);
  }
  const fileSha256 = sha256(raw);
  // The same result may be listed twice in one file.
  const items = [...new Map(results.map((result) => toFinding(tenantId, tool, fileSha256, result)).map((item) => [item.fingerprint, item])).values()];
  return { ok: true, format: tool, source_file_sha256: fileSha256, count: items.length, items };
}
